package main

// Secret-door console status + node rows. No reachability
// judgement UI (user ruling 2026-12-15): nodes are manual
// switches, the panel entrance follows the tunnel switch, and
// this card only reports facts -- tunnel/panel entrance, publish
// address candidate, explicit-off and engine errors. Plain
// wording only (user ruling 2026-12-15: no cat/mouse elements).

import (
	"bufio"
	"fmt"
	"html"
	"net/url"
	"strings"
)

// reachStatusHTML keeps the combined nodes+status rendering for
// callers/tests; the console page uses the split parts.
func (s *runtimeState) reachStatusHTML(base, csrf string) string {
	_, nodes, status := s.reachConsoleParts(base, csrf)
	return nodes + status
}

// nodeBlockedReason says why pressing 启动 cannot start this node
// right now ("" = it can). A start button that writes "on" into a
// form derivation that will always cut the node is a fake button:
// the row disables it, the detail explains, and the action
// endpoint rejects a forged start with the same reason.
func (s *runtimeState) nodeBlockedReason(proto string) string {
	in := s.currentFormInput()
	switch proto {
	case "tcp", "udp":
		if !in.directCap {
			return "直连未启用（策略关闭/当前配置不含），先在设置里开启直连再启动"
		}
		if proto == "udp" && !in.hy2Cap {
			return "当前配置未包含 UDP 直连，启动不了"
		}
	case "ws":
		switch {
		case in.intent.offline:
			return "隧道被 OFFLINE/DISABLE_ARGO 硬关闭，任何开关压不过；改面板变量并重启后才能启动"
		case in.intent.explicitOff:
			return "隧道已显式关闭（TUNNEL_ENABLE=0 或 TUNNEL_MODE=off），先开隧道接入/改隧道模式再启动"
		case in.offlineForm:
			return "当前配置无隧道组件，启动不了"
		}
	}
	return ""
}

// nodeBadge is the big-word state, from engine/connector actuals,
// never from desired form alone: a node whose inbound never bound
// must not wear 运行中 while only the small print admits it.
func nodeBadge(run, actualLive, published bool) (string, bool) {
	switch {
	case !run:
		return "已停止", false
	case actualLive && published:
		return "运行中 · 已公布", true
	case actualLive:
		return "运行中 · 未公布", true
	default:
		return "未运行 · 未公布", false
	}
}

// reachConsoleParts returns (header badges, node rows card,
// status detail card) for the reskinned secret console.
func (s *runtimeState) reachConsoleParts(base, csrf string) (string, string, string) {
	f := s.currentForm()
	in := s.currentFormInput()
	engineBuilt, liveTCP, liveUDP, liveWS, engineErr := s.engineActual()
	linkFail := s.linkFailure()
	s.mu.RLock()
	argoDomain, tunnelUp := s.argoDomain, s.tunnelUp
	certOK := s.certPin != ""
	inboundLive := s.argoInboundLive
	s.mu.RUnlock()
	r := s.reach()
	r.mu.Lock()
	egress := r.egress
	r.mu.Unlock()

	// --- node rows ---
	pubTCP, pubUDP, pubWS := s.reachPublishable()
	var nb strings.Builder
	showTCP, showUDP, cardNote := reachCardPlan(s)
	nb.WriteString(`<div class="card nodes">`)
	if cardNote != "" {
		nb.WriteString(`<p class="muted">` + html.EscapeString(cardNote) + `</p>`)
	}
	if showTCP {
		nb.WriteString(s.reachNodeCard(base, csrf, "tcp", "REALITY", "直连 TCP",
			f.runTCP, pubTCP, f.cutTCPReason, in.nodeTCP, engineBuilt, liveTCP))
	}
	if showUDP {
		reason := f.cutUDPReason
		if f.runUDP && !certOK {
			reason = "no-cert"
		}
		nb.WriteString(s.reachNodeCard(base, csrf, "udp", "Hysteria2", "直连 UDP",
			f.runUDP, pubUDP, reason, in.nodeUDP, engineBuilt, liveUDP))
	}
	wsState := "已停用"
	switch {
	case f.role == rolePanelOnly || f.role == rolePanelHook:
		wsState = "已停用（面板专用隧道）"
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
		wsState = "未公布：WS 服务未建立"
	case f.runWS:
		wsState = "未公布：引擎服务未确认"
	case !f.wantConnector:
		wsState = "隧道未开启（开隧道接入或把本节点设为开）"
	}
	wsLive := f.runWS && tunnelUp && argoDomain != "" && inboundLive && liveWS &&
		!hardLinkFailure(linkFail)
	wsBadge, wsBadgeOn := nodeBadge(f.runWS, wsLive, pubWS)
	wsDetail := html.EscapeString(wsState) + ` · 角色 ` + html.EscapeString(f.role.labelCN()) +
		` · 重启 = 连接器重启，临时域名可能变化。`
	if blocked := s.nodeBlockedReason("ws"); blocked != "" && !f.runWS {
		wsDetail += ` ` + html.EscapeString(blocked) + `。`
	}
	nb.WriteString(s.reachNodeRow(base, csrf, "ws", tunnelCardTitle, reachWSLabel(s),
		f.runWS, in.nodeWS, wsBadge, wsBadgeOn, wsDetail))
	nb.WriteString(`</div>`)

	// --- status card ---
	var b strings.Builder
	b.WriteString(`<div class="card">` +
		` <strong>状态</strong> <span class="muted">默认三节点全开，不通逐个关；面板入口随隧道开关。</span>`)
	if legacy := s.legacyReachKeysPresent(); len(legacy) > 0 {
		fmt.Fprintf(&b, `<p class="warn">旧设置 %s 已废弃，现默认三节点全开、不通逐个关；下次保存会自动清除旧键。</p>`,
			html.EscapeString(strings.Join(legacy, "/")))
	}
	if raw := s.getEnv("NODE_HOST", ""); raw != "" && s.manualNodeHost() == "" {
		b.WriteString(`<p class="bad">NODE_HOST 格式不合法，已忽略，请修正。</p>`)
	}
	ingress := s.ingressCandidate()
	switch {
	case ingress != "" && egress != "" && ingress == egress && s.manualNodeHost() == "":
		pubPort := s.port
		if mp := s.manualNodePort(); mp > 0 {
			pubPort = mp
		}
		fmt.Fprintf(&b, `<p class="warn">直连公布地址暂用出口 IP %s 作候选（未必是入网地址，入出不同时可能不通，节点照常公布，不通在上方逐个关）。`+
			`确认它就是入网地址后一键转手动入口（公布端口 %d，映射不同先改 NODE_PORT）。</p>`,
			html.EscapeString(egress), pubPort)
		if s.envManaged("NODE_HOST") {
			b.WriteString(`<p class="warn">NODE_HOST 已在环境变量里设置，控制台改不动，请在面板变量里填写。</p>`)
		} else {
			b.WriteString(reachActionForm(base, csrf, "confirm-egress", "", "一键确认转手动入口"))
		}
	case ingress != "":
		pubPort := s.port
		if mp := s.manualNodePort(); mp > 0 {
			pubPort = mp
		}
		fmt.Fprintf(&b, `<p class="muted">直连公布地址 %s:%d</p>`, html.EscapeString(ingress), pubPort)
	default:
		b.WriteString(`<p class="muted">暂无可用公布地址（等出口候选探测，或填手动入口 NODE_HOST）</p>`)
	}
	if f.role != roleOff {
		state := "连接器启动中"
		switch {
		case tunnelUp && argoDomain != "":
			state = tunnelDoorPrefix + argoDomain + s.adminSecretPath()
		case linkFail == "refused":
			state = "连接器被拒绝（refused），长退避自动重试中，面板隧道入口暂不可用"
		case hardConnectorFailure(linkFail):
			state = "连接器硬失败（" + linkFail + "），不会自动重试，面板隧道入口不可用"
		case linkFail == "off":
			state = "连接器已关闭"
		case linkFail != "" && linkFail != "warming":
			state = "连接器未通（" + linkFail + "），退避重试中"
		case argoDomain == "":
			state = "连接器启动中，等域名注册"
		}
		fmt.Fprintf(&b, `<p class="muted">面板入口（%s）：%s</p>`,
			html.EscapeString(f.role.labelCN()), html.EscapeString(state))
		if strings.HasSuffix(argoDomain, quickTunnelSuffix) {
			b.WriteString(`<p class="muted">临时隧道域名重启会变；固定隧道可稳定入口。</p>`)
		}
	} else {
		b.WriteString(`<p class="muted">面板入口：直连（隧道未开启；没有直连入口的部署请开隧道接入，面板随隧道进来）。</p>`)
	}
	if in.intent.offline {
		b.WriteString(`<p class="warn">隧道硬显式关闭（OFFLINE/DISABLE_ARGO），面板隧道入口不启用，任何开关都压不过；订阅只公布真正在跑的节点。</p>`)
	} else if in.intent.explicitOff {
		b.WriteString(`<p class="warn">隧道已显式关闭，面板走直连；订阅只公布真正在跑的节点。</p>`)
	}
	if engineErr != "" {
		fmt.Fprintf(&b, `<p class="bad">引擎实际状态异常：%s，节点行与订阅已按实际服务状态标注。</p>`,
			html.EscapeString(engineErrLabel(engineErr)))
	}
	if f.comboNote == "offline-form" {
		b.WriteString(`<p class="warn">当前配置无隧道组件，面板隧道入口不可用。</p>`)
	}
	if reachWebhookActive(s) {
		b.WriteString(`<p class="muted">接收服务：运行中</p>`)
	}
	// Heartbeat status line: previously computed but never
	// rendered (dead code), so a bind failure or UDP_GAME=0
	// was invisible in the console.
	fmt.Fprintf(&b, `<p class="muted">%s</p>`,
		html.EscapeString(s.udpHeartbeatStatus()))
	b.WriteString(`</div>`)

	// --- header badges ---
	// Header count is actual live inbounds, not desired form.
	shown, running := 1, 0
	if showTCP {
		shown++
		if engineBuilt && liveTCP {
			running++
		}
	}
	if showUDP {
		shown++
		if engineBuilt && liveUDP {
			running++
		}
	}
	if wsLive {
		running++
	}
	anyPub := pubTCP || pubUDP || pubWS
	var hb strings.Builder
	runLabel := "已停止"
	if running == shown {
		runLabel = "运行中"
	} else if running > 0 {
		runLabel = fmt.Sprintf("%d/%d 运行中", running, shown)
	}
	hb.WriteString(`<span class="badge` + map[bool]string{true: " on", false: ""}[running > 0] +
		`">` + runLabel + `</span> `)
	if anyPub {
		hb.WriteString(`<span class="badge on">节点通</span>`)
	} else {
		hb.WriteString(`<span class="badge">节点暂未公布</span>`)
	}
	return hb.String(), nb.String(), b.String()
}

func (s *runtimeState) reachNodeRow(base, csrf, proto, title, sub string,
	run bool, mode, badge string, badgeOn bool, detailHTML string) string {
	key := map[string]string{"tcp": "NODE_TCP", "udp": "NODE_UDP", "ws": "NODE_WS"}[proto]
	disabled := ""
	if s.envManaged(key) {
		disabled = " disabled"
	}
	var b strings.Builder
	b.WriteString(`<div class="node-row"><div class="node-name">` +
		html.EscapeString(title) + ` <span class="sub">` + html.EscapeString(sub) + `</span></div>`)
	if badgeOn {
		b.WriteString(`<span class="badge on">` + html.EscapeString(badge) + `</span>`)
	} else {
		b.WriteString(`<span class="badge">` + html.EscapeString(badge) + `</span>`)
	}
	quickVal, quickLabel, quickClass := "on", "启动", ""
	if run {
		quickVal, quickLabel, quickClass = "off", "停止", ` class="stop"`
	} else if s.nodeBlockedReason(proto) != "" {
		disabled = " disabled" // fake start: reason is in the detail
	}
	b.WriteString(`<form method="post" action="` + base + `/reach" style="display:inline">` +
		`<input type="hidden" name="csrf" value="` + csrf + `">` +
		`<input type="hidden" name="action" value="node">` +
		`<input type="hidden" name="proto" value="` + proto + `">` +
		`<input type="hidden" name="value" value="` + quickVal + `">` +
		`<button type="submit"` + quickClass + disabled + `>` + quickLabel + `</button></form></div>`)
	b.WriteString(`<div class="node-detail">` + detailHTML)
	b.WriteString(s.reachNodeControls(base, csrf, proto, mode, run))
	b.WriteString(`</div>`)
	return b.String()
}

func reachActionForm(base, csrf, action, value, label string) string {
	return `<form method="post" action="` + base + `/reach" style="display:inline">` +
		`<input type="hidden" name="csrf" value="` + csrf + `">` +
		`<input type="hidden" name="action" value="` + action + `">` +
		`<input type="hidden" name="value" value="` + html.EscapeString(value) + `">` +
		`<button type="submit">` + html.EscapeString(label) + `</button></form>`
}

func (s *runtimeState) reachNodeControls(base, csrf, proto, cur string, run bool) string {
	disabled := ""
	key := map[string]string{"tcp": "NODE_TCP", "udp": "NODE_UDP", "ws": "NODE_WS"}[proto]
	if s.envManaged(key) {
		disabled = " disabled"
	}
	var b strings.Builder
	b.WriteString(`<div class="rrow" style="margin-top:4px"><form method="post" action="` + base + `/reach" style="display:inline">` +
		`<input type="hidden" name="csrf" value="` + csrf + `">` +
		`<input type="hidden" name="action" value="node">` +
		`<input type="hidden" name="proto" value="` + proto + `">` +
		`<select name="value"` + disabled + `>`)
	autoLabel, onLabel := "开（默认·跟随）", "开（固定）"
	if proto == "ws" {
		autoLabel, onLabel = "随隧道开关", "开（固定起隧道）"
	}
	for _, opt := range []struct{ v, label string }{
		{"auto", autoLabel}, {"on", onLabel}, {"off", "停用"},
	} {
		sel := ""
		if cur == opt.v {
			sel = " selected"
		}
		b.WriteString(`<option value="` + opt.v + `"` + sel + `>` + opt.label + `</option>`)
	}
	b.WriteString(`</select> <button type="submit"` + disabled + `>应用</button></form>`)
	if run || proto == "ws" && deriveForm(s.currentFormInput()).role != roleOff {
		b.WriteString(reachActionForm(base, csrf, "restart", proto, "重启"))
	} else {
		// Restarting a stopped node is a fake success; disable
		// it here and reject it at the endpoint too.
		b.WriteString(`<button type="button" disabled>重启</button>`)
	}
	b.WriteString(`</div>`)
	if disabled != "" {
		b.WriteString(`<p class="muted">已在面板环境变量里设置。</p>`)
	}
	return b.String()
}

func engineErrLabel(code string) string {
	switch code {
	case "hy2-bind-failed":
		return "HY2 服务绑定失败，已摘公布"
	case "rebuild-failed":
		return "配置切换失败，已恢复上一配置"
	case "rollback-failed":
		return "重建与回滚均失败，节点未公布"
	case "engine-failed":
		return "引擎启动失败"
	case "rebuild-exhausted":
		return "配置切换多次未成功，引擎仍按旧配置运行，订阅按实际服务状态公布；稍后会自动重试，也可手动重启节点"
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
	run, pub bool, reason, node string,
	engineBuilt, live bool) string {
	state := "运行中"
	if !run {
		switch reason {
		case "manual-off":
			state = "手动停用"
		case "direct-disabled":
			state = "直连未启用（策略关闭）"
		case "not-compiled":
			state = "当前配置未包含"
		default:
			state = "已停用"
		}
	} else if engineBuilt && !live {
		if proto == "udp" {
			state = "未运行，未公布：HY2 服务未绑定（端口被占或绑定失败）"
		} else {
			state = "未运行，未公布：引擎服务未建立"
		}
	} else if !engineBuilt {
		state = "等待引擎启动，未公布确认"
	} else if !pub {
		if reason == "no-cert" {
			state = "运行中，未公布：证书不可用"
		} else {
			state = "运行中，暂无可用公布地址（等出口候选探测，或填手动入口 NODE_HOST）"
		}
	} else {
		state = "运行中 · 已公布"
	}
	detail := html.EscapeString(state)
	if blocked := s.nodeBlockedReason(proto); blocked != "" && !run {
		detail += " · " + html.EscapeString(blocked) + "。"
	}
	detail += " · 重启 = 引擎重建，全节点短暂中断。"
	badge, badgeOn := nodeBadge(run, engineBuilt && live, pub)
	return s.reachNodeRow(base, csrf, proto, title, sub, run, node, badge, badgeOn, detail)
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
	case "node":
		// Serialise with whole-form adminSave (adminSaveMu):
		// persist alone was serialised, but node persist ->
		// applyForm could interleave a form save's
		// read-current -> persist -> apply and invert the
		// persisted switch against the live form.
		adminSaveMu.Lock()
		defer adminSaveMu.Unlock()
		key := map[string]string{"tcp": "NODE_TCP", "udp": "NODE_UDP", "ws": "NODE_WS"}[proto]
		if key == "" || s.envManaged(key) {
			return s.adminWrite(bw, req, 400, adminPage("已拒绝",
				"<p class=\"err\">节点不合法或已在环境变量里设置。</p>"), nil, keep)
		}
		v := normNodeSwitch(value)
		if value != "auto" && value != "on" && value != "off" {
			return reject(400, "节点开关值不合法，未改动。")
		}
		if v == "on" {
			if blocked := s.nodeBlockedReason(proto); blocked != "" {
				return reject(409, "启动未执行："+blocked+"。")
			}
		}
		if err := save(map[string]string{key: v}); err != nil {
			return s.adminWrite(bw, req, 500, adminPage("保存失败",
				"<p class=\"err\">保存失败。</p>"), nil, keep)
		}
		s.applyForm(true)
		// Synchronous: the redirect target's copy row must not
		// hand out the pre-switch node list (P1-11).
		s.refreshSubscription()
	case "restart":
		switch proto {
		case "ws":
			// Decision + write under relayDecisionMu as one
			// step: checking explicit-off/role before the
			// lock let a save's "off" land between check
			// and write, and this restart then resurrected
			// the connector behind the operator's off.
			relayDecisionMu.Lock()
			if s.reachStopped() {
				relayDecisionMu.Unlock()
				return reject(409, "运行时已停止，重启未执行。")
			}
			in := s.currentFormInput()
			if in.intent.explicitOff {
				relayDecisionMu.Unlock()
				return reject(409, "隧道已显式关闭，重启未执行。")
			}
			if deriveForm(in).role == roleOff {
				relayDecisionMu.Unlock()
				return reject(409, "隧道未开启，重启未执行；先启动隧道节点或开隧道接入。")
			}
			// Signal only: the launcher owns the connector, so this
			// is queued, not applied. Temporary domain may change.
			s.writeRelayWant("restart")
			relayDecisionMu.Unlock()
			resultTitle, resultBody, resultLoc = "重启信号已发出", "连接器重启已排队，临时域名可能变化，稍后刷新确认。", base+"?saved=queued"
		case "tcp", "udp":
			f := deriveForm(s.currentFormInput())
			if proto == "tcp" && !f.runTCP || proto == "udp" && !f.runUDP {
				return reject(409, "该节点已停用/未启用，重启未执行；先启动它。")
			}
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
			if s.reachStopped() {
				return reject(409, "运行时已停止，重启未执行。")
			}
			if !s.claimArgoRebuild() {
				return reject(409, "引擎重建忙，重启未执行，稍后再试。")
			}
			// Re-check under the claim: the node may have
			// been switched off (or rt1 landed) between
			// the first check and the claim; restarting
			// then would rebuild a form nobody wants.
			f2 := deriveForm(s.currentFormInput())
			if proto == "tcp" && !f2.runTCP || proto == "udp" && !f2.runUDP ||
				s.reachStopped() {
				s.mu.Lock()
				s.argoRebuildBusy = false
				s.mu.Unlock()
				return reject(409, "该节点已停用/运行时已停止，重启未执行。")
			}
			f = f2
			// Synchronous: the 303 below is only sent after the
			// rebuild actually ran; failure is a real 500.
			s.syncArgoInboundLive()
			// Heartbeat收口: a degraded HY2 leaves the
			// standalone heartbeat on the UDP port; this
			// restart is the operator's self-rescue and must
			// release that port before the engine rebinds
			// HY2, or the rescue rebuild degrades again and
			// HY2 never self-heals. Sync after the claim is
			// released, success or failure, so a still-
			// degraded HY2 gets its heartbeat back.
			if f.runUDP {
				s.stopUDPHeartbeat()
			}
			build := buildFn
			if build == nil {
				build = s.startEmbeddedEngine
			}
			err := build()
			s.mu.Lock()
			s.argoRebuildBusy = false
			s.mu.Unlock()
			s.syncUDPHeartbeat()
			if err != nil {
				return reject(500, "引擎重启失败，未应用；卡片与订阅已按实际服务状态标注。")
			}
			go s.refreshSubscription()
			resultTitle, resultBody = "已重启", "引擎已重建，正在返回…"
		default:
			return reject(400, "重启对象不合法，未执行。")
		}
	case "confirm-egress":
		adminSaveMu.Lock()
		defer adminSaveMu.Unlock()
		if s.envManaged("NODE_HOST") {
			return reject(409, "NODE_HOST 已在环境变量里设置，控制台改不动，未保存。")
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
	consoleLogPush("[ok] 控制台动作 " + action + " " + proto + " " + value)
	return s.adminWrite(bw, req, 303, adminPage(resultTitle, "<p>"+html.EscapeString(resultBody)+"</p>"),
		[]headerPair{{"Location", resultLoc}}, keep)
}
