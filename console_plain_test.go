package main

import (
	"strings"
	"testing"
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
	}
	for _, scope := range []string{"secret", "game"} {
		for _, f := range adminFields(scope) {
			surfaces["field "+f.key] = f.label + " " + f.note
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
