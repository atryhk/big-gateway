package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// Plain backend wording gate (user ruling 2026-12-15): the
// console, its logs and variable notes use ordinary service
// words. Self-reporting jargon must not creep back -- checked on
// the rendered secret console, every variable label/note, the
// media card and the decoded encoded console strings.
func TestConsolePlainWording(t *testing.T) {
	banned := []string{"多路复用", "伪装", "猫鼠", "鼠洞", "大门", "小径",
		"哨兵", "蜜罐", "中继", "入站", "出站", "优选", "暖场", "值班",
		"取回台", "门面", "站长", "混淆", "指纹", "分流", "回源",
		"探针", "藏得住", "冠军", "🐭", "🐱", "实质：",
		"源站不暴露", "直连回潮", "隧道隧道", "骨架", "掩护"}
	s := adminTestState(t)
	surfaces := map[string]string{
		"secret console": s.adminSettingsForm("secret", "/x", "csrf"),
		"ordinary door":  s.adminSettingsForm("game", "/admin", "csrf"),
		"media card":     s.mediaDivisionCard(),
		"console note":   consoleNote,
		"console title":  consoleTitle,
		"tunnel card":    tunnelCardTitle,
		"tunnel door":    tunnelDoorPrefix,
		"notify mark":    notifyMarkPrefix,
		"alert head":     alertHeadLine,
		"alert lock":     alertLockLine,
		"role solo":      roleLabelSolo,
		"role combo":     roleLabelCombo,
		"quick suffix":   quickTunnelSuffix,
		"notify ident":   s.notifyIdentityAt(time.Unix(0, 0)),
		"tg card done":   s.honeypotCardResult(time.Unix(0, 0), rotateDone, 0),
		"tg card merged": s.honeypotCardResult(time.Unix(0, 0), rotateDebounced, 3),
		"tg card failed": s.honeypotCardResult(time.Unix(0, 0), rotateFailed, 0),
	}
	for _, scope := range []string{"secret", "game"} {
		for _, f := range adminFields(scope) {
			surfaces["field "+f.key] = f.label + " " + f.note
		}
	}
	// Console log lines are literals at their push sites; scan
	// those source lines so a jargon log line cannot slip past
	// the rendered-surface checks above.
	for _, file := range []string{"admin.go", "industrial.go",
		"reach_admin.go", "core.go"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, "consoleLogPush(") {
				surfaces[file+" log: "+line] = line
			}
		}
	}
	for name, text := range surfaces {
		for _, word := range banned {
			if strings.Contains(text, word) {
				t.Errorf("%s still carries %q", name, word)
			}
		}
	}
}
