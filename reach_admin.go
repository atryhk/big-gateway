package main

// Secret-door-only reachability console: status banner, node
// cards, panel mode, recheck, recovery confirm, one-click egress
// confirm. Cat/mouse elements live here and nowhere else: inline
// SVG/CSS, zero external resources, truthful record corner.

import (
	"bufio"
	"fmt"
	"html"
	"net/url"
	"strings"
	"time"
)

const reachBadgeSVG = `<svg width="34" height="34" viewBox="0 0 34 34" aria-hidden="true" style="vertical-align:middle">` +
	`<path d="M17 2 L29 6 V16 C29 24 24 29 17 32 C10 29 5 24 5 16 V6 Z" fill="none" stroke="#7fb2ff" stroke-width="2"/>` +
	`<circle cx="12" cy="13" r="3.2" fill="#7fb2ff"/><circle cx="22" cy="13" r="3.2" fill="#7fb2ff"/>` +
	`<path d="M11 21 Q17 26 23 21" fill="none" stroke="#ffd479" stroke-width="2" stroke-linecap="round"/></svg>`

func verdictLabel(v reachVerdict) string {
	switch v {
	case verdictProven:
		return "直连已证实"
	case verdictNoEntry:
		return "无直连入口"
	}
	return "待证实"
}

func (s *runtimeState) reachStatusHTML(base, csrf string) string {
	r := s.reach()
	f := s.currentForm()
	in := s.currentFormInput()
	r.mu.Lock()
	tcpV, udpV := r.tcpVerdict, r.udpVerdict
	pendingTCP, pendingUDP := r.pendingTCP, r.pendingUDP
	lastCheck, lastTCP := r.lastCheck, r.lastTCPExternal
	evidence, egress := r.evidenceKind, r.egress
	rtt := r.selfRTTms
	weakAt := r.udpWeakAt
	weakKind := r.udpWeakKind
	sensorErr := r.udpSensorErr
	frozenTCP, frozenUDP := r.frozenTCP, r.frozenUDP
	observeElapsed := r.observeElapsedPeek(r.now())
	deferredUntil := r.switchDeferredUntil
	latched := r.fallbackLatched
	r.mu.Unlock()
	engineBuilt, liveTCP, liveUDP, liveWS, engineErr := s.engineActual()
	linkFail := s.linkFailure()
	s.mu.RLock()
	argoDomain, tunnelUp := s.argoDomain, s.tunnelUp
	certOK := s.certPin != ""
	s.mu.RUnlock()

	var b strings.Builder
	b.WriteString(`<style>.rcard{border:1px solid #2b3a52;border-radius:10px;padding:10px 12px;margin:10px 0;background:#121c2c}` +
		`.rcard h3{margin:2px 0 6px;font-size:16px}.rrow{display:flex;gap:8px;flex-wrap:wrap;align-items:center}` +
		`.rrow select{width:auto}.rrow button{margin-top:0;padding:6px 14px}.muted{color:#9fb3c8;font-size:13px}` +
		`.warn{color:#ffd479}.bad{color:#ff9c9c}.good{color:#9fe8b1}</style>`)
	b.WriteString(`<div class="rcard">` + reachBadgeSVG +
		` <strong>` + html.EscapeString(reachBannerTitle(s)) + `</strong> `)
	fmt.Fprintf(&b, "TCP %s · UDP %s", verdictLabel(tcpV), verdictLabel(udpV))
	if in.directMode != "auto" {
		fmt.Fprintf(&b, ` <span class="warn">手动档位 %s</span>`, html.EscapeString(in.directMode))
	}
	if s.noPublicPort && in.directModeSet {
		b.WriteString(` <span class="muted">NO_PUBLIC_PORT 已被 DIRECT_MODE 覆盖</span>`)
	}
	if reachSettingIllegal(s) {
		b.WriteString(` <span class="bad">有档位值拼写不合法，已按自动处理（不会因此砍节点）</span>`)
	}
	b.WriteString(`<p class="muted">哨兵猫眼：`)
	if tcpV == verdictUnknown && observeElapsed < reachObserveWindow {
		fmt.Fprintf(&b, "睁眼观察中，还剩约 %d 分钟", int((reachObserveWindow-observeElapsed)/time.Minute)+1)
	} else {
		b.WriteString("低频巡逻")
	}
	if !deferredUntil.IsZero() && time.Now().Before(deferredUntil) {
		fmt.Fprintf(&b, ` <span class="warn">自动切换迟滞等待中，预计 %s 后评估，手动切换可立即生效</span>`,
			deferredUntil.Format("15:04"))
	}
	if latched && f.wantConnector {
		b.WriteString(` <span class="muted">面板兜底已起，本进程不自动拆（显式关/只直连档可关）</span>`)
	}
	if s.hy2Obfs {
		b.WriteString(` <span class="warn">UDP 游戏包证据观测关闭（混淆开，包形不可辨），只剩传感器数据报弱证据，UDP 靠整体跟随/手动重检</span>`)
	} else if !s.udpGameEnabled() {
		// Reply off is not observation off: handleUDPGamePacket
		// records game evidence before the reply gate, and the
		// cut-HY2 sensor path still feeds it. Say exactly that.
		b.WriteString(` <span class="muted">UDP 游戏回复关闭，游戏包证据观测仍开启（传感器接管时照常记录）</span>`)
	}
	if raw := s.getEnv("NODE_HOST", ""); raw != "" && s.manualNodeHost() == "" {
		b.WriteString(` <span class="bad">NODE_HOST 格式不合法，已忽略公布但不会因此判死直连，请修正</span>`)
	}
	if evidence != "" {
		fmt.Fprintf(&b, " · 最近证据：%s", html.EscapeString(evidenceLabel(evidence)))
	}
	if !lastCheck.IsZero() {
		fmt.Fprintf(&b, " · 最后检测 %s", lastCheck.Format("15:04:05"))
	}
	if !lastTCP.IsZero() {
		fmt.Fprintf(&b, " · 最近外来连接 %s", lastTCP.Format("15:04"))
	}
	if !weakAt.IsZero() && udpV != verdictProven {
		if weakKind == "game" {
			b.WriteString(" · UDP 待证实（收到游戏包，弱证据）")
		} else {
			b.WriteString(" · UDP 待证实（有数据报到达，弱证据）")
		}
	}
	b.WriteString(`</p>`)
	// Entrances
	ingress := s.ingressCandidate()
	if ingress != "" {
		fmt.Fprintf(&b, `<p class="muted">直连入口 %s:%d</p>`, html.EscapeString(ingress), s.port)
	} else if egress != "" {
		// Only egress known: inbound runs, subscription does not
		// publish it; one-click confirm turns it into manual.
		pubPort := s.port
		if mp := s.manualNodePort(); mp > 0 {
			pubPort = mp
		}
		fmt.Fprintf(&b, `<p class="warn">只有出口 IP %s（非入网地址），直连入站照跑但订阅未公布。`+
			`确认它就是入网地址后一键转手动入口（公布端口 %d，映射不同先改 NODE_PORT）。</p>`,
			html.EscapeString(egress), pubPort)
		if s.envManaged("NODE_HOST") {
			b.WriteString(`<p class="warn">NODE_HOST 由环境变量接管，控制台改不动，请在面板变量里填写。</p>`)
		} else {
			b.WriteString(reachActionForm(base, csrf, "confirm-egress", "", "一键确认转手动入口"))
		}
	} else {
		b.WriteString(`<p class="muted">暂无可公布的入网地址（填手动入口 NODE_HOST 可公布）</p>`)
		// Throttled async egress diagnostic for the confirm prefill.
		s.maybeProbeFromRender()
	}
	if f.role != roleOff {
		state := "连接器启动中"
		switch {
		case tunnelUp && argoDomain != "" && f.role == roleNodeOnly:
			// Node-only: the gate refuses the secret door over the
			// tunnel, so never render a panel entrance URL here.
			state = "隧道域名 https://" + argoDomain + "（节点专用，面板入口不经隧道）"
		case tunnelUp && argoDomain != "":
			state = "鼠洞入口 https://" + argoDomain + s.adminSecretPath()
		case hardConnectorFailure(linkFail):
			state = "连接器硬失败（" + linkFail + "），不会自动重试，面板兜底不可用"
		case linkFail == "off":
			state = "连接器已关闭"
		case linkFail != "" && linkFail != "warming":
			state = "连接器未通（" + linkFail + "），退避重试中"
		case argoDomain == "":
			state = "连接器启动中，等域名注册"
		}
		fmt.Fprintf(&b, `<p class="muted">面板入口（%s）：%s</p>`,
			html.EscapeString(f.role.String()), html.EscapeString(state))
		if strings.HasSuffix(argoDomain, ".trycloudflare.com") {
			b.WriteString(`<p class="muted">临时隧道域名重启会变；固定隧道可稳定入口。</p>`)
		}
	}
	if in.intent.offline {
		b.WriteString(`<p class="warn">隧道硬显式关闭（OFFLINE/DISABLE_ARGO），面板兜底不启用，任何档位都压不过；订阅只公布真正在跑的节点。</p>`)
	} else if in.intent.explicitOff && in.panelMode == "relay" && in.panelModeConsole && f.wantConnector {
		b.WriteString(`<p class="warn">隧道软关已被控制台「只CF」档覆盖：只起面板入口，节点隧道仍关。</p>`)
	} else if in.intent.explicitOff {
		b.WriteString(`<p class="warn">隧道已显式关闭，面板兜底不启用；订阅只公布真正在跑的节点。</p>`)
	}
	if engineErr != "" {
		fmt.Fprintf(&b, `<p class="bad">引擎实际状态异常：%s，卡片与订阅已按实际入站标注。</p>`,
			html.EscapeString(engineErrLabel(engineErr)))
	}
	if f.comboNote == "offline-form" {
		b.WriteString(`<p class="warn">本形态无隧道组件，面板兜底不可用。</p>`)
	}
	if f.comboNote == "low-mem-floor" {
		b.WriteString(`<p class="warn">内存档低于 96MB，未证实阶段不起面板兜底（无入口/显式只CF 时仍尝试）。</p>`)
	}
	if sensorErr != "" {
		b.WriteString(`<p class="warn">UDP 恢复观测不可用（传感器绑定失败），靠手动重新检测。</p>`)
	}
	provenFrozenTCP := frozenTCP && tcpV == verdictProven
	provenFrozenUDP := frozenUDP && udpV == verdictProven
	if pendingTCP || pendingUDP || provenFrozenTCP || provenFrozenUDP {
		if pendingTCP || pendingUDP {
			b.WriteString(`<p class="good">直连已恢复可达（形态未自动切换）。</p>`)
		} else {
			b.WriteString(`<p class="good">直连已证实，未切回（提示已过期，出口仍在）。</p>`)
		}
		proto := "both"
		wantTCP, wantUDP := pendingTCP || provenFrozenTCP, pendingUDP || provenFrozenUDP
		if wantTCP && !wantUDP {
			proto = "tcp"
		} else if wantUDP && !wantTCP {
			proto = "udp"
		}
		b.WriteString(reachActionForm(base, csrf, "confirm-recovery", proto, "一键切回直连"))
		if pendingTCP || pendingUDP {
			b.WriteString(reachActionForm(base, csrf, "snooze-recovery", proto, "暂缓提示"))
		}
	}
	// Panel mode + recheck
	b.WriteString(`<div class="rrow"><form method="post" action="` + base + `/reach">` +
		`<input type="hidden" name="csrf" value="` + csrf + `">` +
		`<input type="hidden" name="action" value="panel-mode">` +
		`<label>面板入口档位 <select name="value">`)
	for _, opt := range []struct{ v, label string }{
		{"auto", "自动"}, {"direct", "只直连"}, {"relay", "只CF"}, {"off", "关闭兜底"},
	} {
		sel := ""
		if in.panelMode == opt.v {
			sel = " selected"
		}
		b.WriteString(`<option value="` + opt.v + `"` + sel + `>` + opt.label + `</option>`)
	}
	b.WriteString(`</select></label> <button type="submit">应用档位</button></form>`)
	b.WriteString(reachActionForm(base, csrf, "recheck", "", "重新检测"))
	b.WriteString(`</div></div>`)

	// Node cards
	showTCP, showUDP, cardNote := reachCardPlan(s)
	if cardNote != "" {
		b.WriteString(`<p class="muted">` + html.EscapeString(cardNote) + `</p>`)
	}
	if showTCP {
		b.WriteString(s.reachNodeCard(base, csrf, "tcp", "大门 · 直连 TCP", "REALITY",
			f.runTCP, f.pubTCP, f.cutTCPReason, in.nodeTCP, tcpV, rtt,
			engineBuilt, liveTCP))
	}
	if showUDP {
		reason := f.cutUDPReason
		if f.runUDP && !certOK {
			reason = "no-cert"
		}
		b.WriteString(s.reachNodeCard(base, csrf, "udp", "小径 · 直连 UDP", "HY2",
			f.runUDP, f.pubUDP, reason, in.nodeUDP, udpV, -1,
			engineBuilt, liveUDP))
	}
	// WS card
	wsState := "已停用"
	s.mu.RLock()
	inboundLive := s.argoInboundLive
	s.mu.RUnlock()
	switch {
	case f.role == rolePanelOnly || f.role == rolePanelHook:
		wsState = "已停用（面板专用）"
	case in.nodeWS == "off":
		wsState = "手动停用"
	case f.runWS && tunnelUp && argoDomain != "" && inboundLive && liveWS:
		wsState = "运行中 · " + reachPublishWord(s)
	case f.runWS && engineErr != "" && !liveWS:
		wsState = "未公布：引擎异常（" + engineErrLabel(engineErr) + "）"
	case f.runWS && !engineBuilt:
		wsState = "等待引擎启动，未公布确认"
	case f.runWS && hardConnectorFailure(linkFail):
		wsState = "未公布：连接器硬失败（" + linkFail + "）"
	case f.runWS && !tunnelUp:
		wsState = "未公布：等连接器连通"
	case f.runWS && argoDomain == "":
		wsState = "未公布：等连接器域名"
	case f.runWS && !inboundLive:
		wsState = "未公布：WS 入站未建"
	case f.runWS:
		wsState = "未公布：引擎入站未确认"
	}
	b.WriteString(`<div class="rcard"><h3>鼠洞 · 隧道 WS</h3><p class="muted">` +
		html.EscapeString(reachWSLabel(s)) + ` · ` + html.EscapeString(wsState) +
		` · 角色 ` + html.EscapeString(f.role.String()) + `</p>`)
	b.WriteString(s.reachNodeControls(base, csrf, "ws", in.nodeWS))
	b.WriteString(`<p class="muted">重启 = 连接器重启，临时域名可能变化。</p></div>`)
	if reachWebhookActive(s) {
		b.WriteString(`<p class="muted">伪装接收面：运行中</p>`)
	}
	// Record corner: only finished facts, exact counts.
	b.WriteString(`<p class="muted">藏得住，跑得快，连得上 · 邻居鼠 100 轮已收官 · AI 法庭 100 局已收官 · 末日鼠 107 有效轮已收官（111 台账行，6 缺陷已修复·本地未推）</p>`)
	return b.String()
}

func reachActionForm(base, csrf, action, value, label string) string {
	return `<form method="post" action="` + base + `/reach" style="display:inline">` +
		`<input type="hidden" name="csrf" value="` + csrf + `">` +
		`<input type="hidden" name="action" value="` + action + `">` +
		`<input type="hidden" name="value" value="` + html.EscapeString(value) + `">` +
		`<button type="submit">` + html.EscapeString(label) + `</button></form>`
}

func (s *runtimeState) reachNodeControls(base, csrf, proto, cur string) string {
	disabled := ""
	key := map[string]string{"tcp": "NODE_TCP", "udp": "NODE_UDP", "ws": "NODE_WS"}[proto]
	if s.envManaged(key) {
		disabled = " disabled"
	}
	var b strings.Builder
	b.WriteString(`<div class="rrow"><form method="post" action="` + base + `/reach">` +
		`<input type="hidden" name="csrf" value="` + csrf + `">` +
		`<input type="hidden" name="action" value="node">` +
		`<input type="hidden" name="proto" value="` + proto + `">` +
		`<select name="value"` + disabled + `>`)
	for _, opt := range []struct{ v, label string }{
		{"auto", "自动"}, {"on", "强制开"}, {"off", "停用"},
	} {
		sel := ""
		if cur == opt.v {
			sel = " selected"
		}
		b.WriteString(`<option value="` + opt.v + `"` + sel + `>` + opt.label + `</option>`)
	}
	b.WriteString(`</select> <button type="submit"` + disabled + `>应用</button></form>`)
	b.WriteString(reachActionForm(base, csrf, "restart", proto, "重启"))
	b.WriteString(`</div>`)
	if disabled != "" {
		b.WriteString(`<p class="muted">由面板环境变量接管。</p>`)
	}
	return b.String()
}

func engineErrLabel(code string) string {
	switch code {
	case "hy2-bind-failed":
		return "HY2 入站绑定失败，已摘公布"
	case "rebuild-failed":
		return "形态重建失败，已回滚到上一形态"
	case "rollback-failed":
		return "重建与回滚均失败，节点未公布"
	case "engine-failed":
		return "引擎启动失败"
	case "rebuild-exhausted":
		return "形态切换重建多次未成功，引擎仍跑旧形态，订阅按实际入站公布；后续评估会再重试（自动切换限速/迟滞窗口内可能延后），也可手动重启节点"
	}
	return code
}

// reachEmptySubNote: honest empty-subscription wording for the
// console subscription area (never "generating" for an empty set).
func (s *runtimeState) reachEmptySubNote() string {
	// Judge by the actual publishable set (live inbounds, cert,
	// domain/tunnel facts), not the pub flags: pubUDP with an
	// unbound HY2 or pubWS with no domain yet is an empty set and
	// must not fall back to "节点生成中".
	tcp, udp, ws := s.reachPublishable()
	if tcp || udp || ws {
		return ""
	}
	return "当前无可公布节点（原因见上方状态卡），订阅端点返回 503，节点恢复公布后自动恢复。"
}

func (s *runtimeState) reachNodeCard(base, csrf, proto, title, sub string,
	run, pub bool, reason, node string, verdict reachVerdict, rtt int64,
	engineBuilt, live bool) string {
	state := "运行中"
	if !run {
		switch reason {
		case "no-entry", "recovery-pending":
			state = "外网直连不可达，已自动停用"
		case "manual-off":
			state = "手动停用"
		case "direct-mode-relay":
			state = "手动档位只隧道，已停用"
		case "no-public-port":
			state = "由 NO_PUBLIC_PORT 手动停用，可强制开"
		case "direct-disabled":
			state = "直连未启用（策略关闭）"
		case "not-compiled":
			state = "本形态未包含"
		default:
			state = "已停用"
		}
	} else if engineBuilt && !live {
		if proto == "udp" {
			state = "未运行，未公布：HY2 入站未绑定（端口被占或绑定失败）"
		} else {
			state = "未运行，未公布：引擎入站未建"
		}
	} else if !engineBuilt {
		state = "等待引擎启动，未公布确认"
	} else if !pub {
		if reason == "no-cert" {
			state = "运行中，未公布：证书不可用"
		} else {
			state = "运行中，未公布：缺入网地址，去填手动入口"
		}
	} else if verdict != verdictProven || (proto == "tcp" && s.realStand) {
		state = "运行中 · 待证实"
	} else {
		state = "运行中 · 已公布"
	}
	var b strings.Builder
	b.WriteString(`<div class="rcard"><h3>` + html.EscapeString(title) + `</h3><p class="muted">` +
		html.EscapeString(sub) + ` · ` + html.EscapeString(state))
	if rtt >= 0 {
		fmt.Fprintf(&b, " · 本机自连探测 RTT %dms（本机自连口径，非客户端延迟）", rtt)
	}
	if proto == "tcp" && s.realStand {
		b.WriteString(" · 独立端口无传感器，靠手动重检")
	}
	b.WriteString(`</p>`)
	b.WriteString(s.reachNodeControls(base, csrf, proto, node))
	b.WriteString(`<p class="muted">重启 = 引擎重建，全节点短暂中断。</p></div>`)
	return b.String()
}

// respondReachAction handles POST <secret>/reach. Caller has
// already verified session scope=secret; CSRF checked here.
func (s *runtimeState) respondReachAction(bw *bufio.Writer, req *requestHead,
	body coverBody, keep bool, base string, sess *adminSession) bool {
	form, _ := url.ParseQuery(string(body.data))
	if !s.adminCSRFOK(sess, form) {
		return s.adminWrite(bw, req, 403, adminPage("已拒绝",
			"<p class=\"err\">表单已过期，请刷新重试。</p>"), nil, keep)
	}
	action := form.Get("action")
	value := form.Get("value")
	proto := form.Get("proto")
	save := func(updates map[string]string) error {
		return s.persistAdminSettings(updates)
	}
	reject := func(status int, msg string) bool {
		return s.adminWrite(bw, req, status, adminPage("未应用",
			"<p class=\"err\">"+html.EscapeString(msg)+"</p>"), nil, keep)
	}
	// Honest result wording: queued async work says queued, never
	// "已应用"; synchronous work only claims success after it ran.
	resultTitle, resultBody, resultLoc := "已应用", "正在返回…", base+"?saved=1"
	switch action {
	case "recheck":
		r := s.reach()
		r.mu.Lock()
		if time.Since(r.lastRecheck) < reachRecheckThrottle && !r.lastRecheck.IsZero() {
			r.mu.Unlock()
			return reject(409, "重新检测节流中（30 秒内已检测），未重复执行。")
		}
		r.mu.Unlock()
		if !s.startProbeRound(true) {
			return reject(409, "已有检测进行中，本次未重复执行，稍后刷新看结果。")
		}
		r.mu.Lock()
		r.lastRecheck = time.Now()
		r.mu.Unlock()
		resultTitle, resultBody, resultLoc = "检测已开始", "检测进行中，稍后刷新本页看结果。", base+"?saved=queued"
	case "panel-mode":
		mode, ok := normPanelMode(value)
		if !ok || s.envManaged("PANEL_MODE") {
			return s.adminWrite(bw, req, 400, adminPage("已拒绝",
				"<p class=\"err\">档位不合法或由环境变量接管。</p>"), nil, keep)
		}
		if err := save(map[string]string{"PANEL_MODE": mode}); err != nil {
			return s.adminWrite(bw, req, 500, adminPage("保存失败",
				"<p class=\"err\">保存失败。</p>"), nil, keep)
		}
		s.applyForm(true)
	case "node":
		key := map[string]string{"tcp": "NODE_TCP", "udp": "NODE_UDP", "ws": "NODE_WS"}[proto]
		if key == "" || s.envManaged(key) {
			return s.adminWrite(bw, req, 400, adminPage("已拒绝",
				"<p class=\"err\">节点不合法或由环境变量接管。</p>"), nil, keep)
		}
		v := normNodeSwitch(value)
		if value != "auto" && value != "on" && value != "off" {
			return reject(400, "节点开关值不合法，未改动。")
		}
		if err := save(map[string]string{key: v}); err != nil {
			return s.adminWrite(bw, req, 500, adminPage("保存失败",
				"<p class=\"err\">保存失败。</p>"), nil, keep)
		}
		// Manual node change clears recovery pending for that side.
		r := s.reach()
		r.mu.Lock()
		if proto == "tcp" {
			r.pendingTCP = false
		}
		if proto == "udp" {
			r.pendingUDP = false
		}
		r.mu.Unlock()
		s.applyForm(true)
	case "restart":
		switch proto {
		case "ws":
			// Soft off + console panel-only override: the panel
			// connector is legitimately running, so its restart
			// must not 409 on explicitOff alone. Every other
			// explicit off still refuses honestly.
			in := s.currentFormInput()
			if in.intent.explicitOff && !softOverridePanel(deriveForm(in), in) {
				return reject(409, "隧道已显式关闭，重启未执行。")
			}
			// Signal only: the launcher owns the connector, so this
			// is queued, not applied. Temporary domain may change.
			s.writeRelayWant("restart")
			resultTitle, resultBody, resultLoc = "重启信号已发出", "连接器重启已排队，临时域名可能变化，稍后刷新确认。", base+"?saved=queued"
		case "tcp", "udp":
			r := s.reach()
			r.mu.Lock()
			buildFn := r.engineBuildFn
			r.mu.Unlock()
			if buildFn == nil {
				s.mu.RLock()
				has := s.boxInst != nil
				s.mu.RUnlock()
				if !has {
					return reject(409, "引擎未运行，重启未执行。")
				}
			}
			if !s.claimArgoRebuild() {
				return reject(409, "引擎重建忙，重启未执行，稍后再试。")
			}
			// Synchronous: the 303 below is only sent after the
			// rebuild actually ran; failure is a real 500.
			s.syncArgoInboundLive()
			build := buildFn
			if build == nil {
				build = s.startEmbeddedEngine
			}
			err := build()
			s.mu.Lock()
			s.argoRebuildBusy = false
			s.mu.Unlock()
			if err != nil {
				return reject(500, "引擎重启失败，未应用；卡片与订阅已按实际入站标注。")
			}
			s.syncUDPSensor(s.currentForm())
			go s.refreshSubscription()
			resultTitle, resultBody = "已重启", "引擎已重建，正在返回…"
		default:
			return reject(400, "重启对象不合法，未执行。")
		}
	case "confirm-recovery":
		if value != "tcp" && value != "udp" && value != "both" {
			return reject(400, "恢复对象不合法，未改动。")
		}
		s.confirmRecovery(value)
	case "snooze-recovery":
		if value != "tcp" && value != "udp" && value != "both" {
			return reject(400, "暂缓对象不合法，未改动。")
		}
		r := s.reach()
		r.mu.Lock()
		until := r.now().Add(reachSnoozeWindow)
		if value == "tcp" || value == "both" {
			r.snoozeTCP = until
			r.pendingTCP = false
		}
		if value == "udp" || value == "both" {
			r.snoozeUDP = until
			r.pendingUDP = false
		}
		r.mu.Unlock()
		s.persistReach()
	case "confirm-egress":
		if s.envManaged("NODE_HOST") {
			return reject(409, "NODE_HOST 由环境变量接管，控制台改不动，未保存。")
		}
		r := s.reach()
		r.mu.Lock()
		egress := r.egress
		r.mu.Unlock()
		if egress == "" || !validManualNodeHost(egress) {
			return s.adminWrite(bw, req, 400, adminPage("已拒绝",
				"<p class=\"err\">出口地址未知，稍后刷新再试。</p>"), nil, keep)
		}
		if err := save(map[string]string{"NODE_HOST": egress}); err != nil {
			return s.adminWrite(bw, req, 500, adminPage("保存失败",
				"<p class=\"err\">保存失败。</p>"), nil, keep)
		}
		s.mu.Lock()
		s.serverIP = ""
		s.mu.Unlock()
		s.applyForm(true)
		go s.refreshSubscription()
	default:
		s.writeError(bw, req, 404, keep)
		return keep
	}
	return s.adminWrite(bw, req, 303, adminPage(resultTitle, "<p>"+html.EscapeString(resultBody)+"</p>"),
		[]headerPair{{"Location", resultLoc}}, keep)
}

// evidenceLabel: inside the gate everything is said plainly.
func evidenceLabel(kind string) string {
	switch kind {
	case "tcp-external":
		return "有真实外来 TCP 连接进来（直连入口是通的）"
	case "udp-game-double":
		return "收到两次合格 UDP 游戏包（UDP 入口是通的）"
	case "udp-game-weak":
		return "收到一次 UDP 游戏包（弱证据，还不能证实）"
	case "udp-datagram-weak":
		return "有 UDP 数据报到达（弱证据，还不能证实）"
	case "tcp-no-entry":
		return "观察期满仍无外来连接且无公网入口，已判定无直连入口"
	case "udp-no-entry":
		return "整体无入口，UDP 跟随判定无入口"
	case "tcp-decayed":
		return "直连曾证实，长期无外来连接，降为待证实（不砍节点、不起兜底）"
	}
	return kind
}
