package main

// Plain-form hooks for reach.go (xiaoying/daying): direct nodes
// always compiled, single /ws channel, subscription endpoint on.

import "strings"

func reachDirectCap(s *runtimeState) bool { return true }
func reachHy2Cap(s *runtimeState) bool    { return true }
func reachWebhookActive(s *runtimeState) bool {
	return false
}
func reachHookPath(s *runtimeState) string { return "" }
func reachWSPaths(s *runtimeState) []string {
	return []string{"/ws"}
}
func reachSubEndpoint(s *runtimeState) bool { return true }

// reachTunnelModeOff: same spelling table as the classic
// launcher and heying -- TUNNEL_MODE=off/none/disabled is a soft
// explicit off the core itself recognises (auto-fallback, node
// toggle and watchdog all refuse; console panel-relay may still
// override for panel-only). Recognising it only in the launcher
// left the core able to start the connector anyway.
func reachTunnelModeOff(s *runtimeState) bool {
	switch strings.ToLower(strings.TrimSpace(s.getEnv("TUNNEL_MODE", ""))) {
	case "off", "none", "disabled":
		return true
	}
	return false
}
func reachWSLabel(s *runtimeState) string { return "VMess-WS" }
func reachPublishWord(s *runtimeState) string {
	return "订阅公布"
}

// reachCardPlan: which direct cards render + muted note.
func reachCardPlan(s *runtimeState) (tcp, udp bool, note string) {
	return true, true, ""
}

// adminToggleDefaultOn is the code default of a toggle field when
// nothing is configured, so the console displays (and an unchanged
// save compares against) the real effective state instead of the
// empty environment.
func adminToggleDefaultOn(key string) bool {
	switch key {
	case "NOTIFY_ON", "SIM_PLAYERS", "UDP_GAME", "UDP_LAX", "MEDIA_ENABLE",
		"MEDIA_PUBLIC_FETCH":
		return true
	case "UDP_BRUTAL":
		return true // big-mouse code default: Brutal on (core.go)
	}
	return false
}
