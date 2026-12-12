package main

// 128 MB 专用档（low-memory profile）。
//
// 这个文件只做一件事：把“这台机器只有 128 MB”翻译成一组具体的运行时参数。
// 原来的自适应逻辑（tuneRuntime 里的分段表）是为 256 MB 及以上的面板写的，
// 128 MB 那一档只是把堆比例压到 0.45、连接上限压到 64，仍然按“堆是主体”
// 来分配。128 MB 上不是这样：解压后的核心镜像（约 24 MB，匿名 memfd 页）、
// 启动器解释器、QUIC 的每连接缓冲都在 GOMEMLIMIT 之外，先吃掉将近一半。
//
// 所以 128 MB 档单独有一套数值，并且额外把“堆外”的开销一起压下来：
//
//	                   旧 128 MB 档        128 MB 专用档
//	堆比例             0.45 (57.6 MB)      0.34 (43.5 MB)
//	GOGC               100                 50
//	连接上限           64                  48
//	GOMAXPROCS         2                   2（封顶）
//	relay 缓冲         32 KiB              16 KiB
//	请求头上限         32 KiB              16 KiB
//	坏体排空上限       1 MiB               256 KiB
//
// 数值是存活与速度的折中，不是一味压小：连接 24 时浏览器几十条并行
// 连接就打满、GOGC 30 让 GC 周期数约为默认的 3 倍、8 KiB 请求头会
// 误伤带大 Cookie 的请求。48 连接 / GOGC 50 / 16 KiB 头的内存代价
// （每连接多几 KiB 缓冲）远小于它们换回的可用性，堆比例则不动——
// 那是真正决定会不会被 OOM kill 的一项。
//
// 触发方式有两种，先看环境变量再看 cgroup：
//
//	LOW_MEM=1            显式打开（面板没给 cgroup 限额时用这个）
//	LOW_MEM=0            显式关闭（在 128 MB 机器上想用旧行为时用）
//	memory.max <= 160MB  自动打开
//
// 160 MB 是上界而不是 128 MB：面板常见写法是 128M，但 cgroup 报出来的
// 数值有时带一点余量（例如 134217728 之外再加 8 MB 的预留），卡在
// 128 MB 整会漏掉这些机器。

import (
	"os"
	"strconv"
	"strings"
)

const (
	// lowMemCeiling 是“按 128 MB 档处理”的上界。超过它的机器走原来的分段表。
	lowMemCeiling = 160 << 20
	// lowMemHard 是真正的 128 MB 面板值；低于它的机器再降一档。
	lowMemHard = 128 << 20
	// lowMemFloor 以下（96 MB）连 128 MB 档的数值都嫌大。
	lowMemFloor = 96 << 20
)

// lowMemMode 在 tuneRuntime 里定下来，之后只读。缓冲尺寸、连接上限、
// 订阅生成都读它，避免每个函数各自再判断一次 cgroup。
var lowMemMode bool

// lowMemExplicit 解析 LOW_MEM。返回 (值, 是否显式设置)。
func lowMemExplicit() (bool, bool) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("LOW_MEM")))
	switch raw {
	case "":
		return false, false
	case "1", "true", "on", "yes", "y":
		return true, true
	case "0", "false", "off", "no", "n":
		return false, true
	}
	// 不是布尔字面量时按“显式要求”对待：LOW_MEM=128 这类写法也能开。
	if n, err := strconv.Atoi(raw); err == nil && n > 0 {
		return true, true
	}
	return false, false
}

// lowMemWanted 决定这次启动是否进入 128 MB 专用档。
func lowMemWanted(limit int64) bool {
	if on, explicit := lowMemExplicit(); explicit {
		return on
	}
	return limit > 0 && limit <= lowMemCeiling
}

// lowMemTier 把限额分成三档，返回堆比例 / GOGC / 连接上限。
//
// 三档的分界不是拍脑袋：96 MB 以下连核心镜像加启动器都快占满，
// 128-160 MB 是“刚好够”的区间，160 MB 以上交回原来的分段表。
func lowMemTier(limit int64) (fraction float64, gogc int, conns int) {
	switch {
	case limit > 0 && limit < lowMemFloor:
		return 0.28, 30, 24
	case limit > 0 && limit < lowMemHard:
		return 0.30, 40, 32
	default:
		return 0.34, 50, 48
	}
}

// lowMemChunk 返回 relay 拼接用的读块大小。
//
// relayChunkPool 是 sync.Pool，每个 P 保留一块；32 KiB × 2 个 P 只是
// 64 KiB，但拼接连接一多，单块大小就直接乘上连接数。16 KiB 是折中：
// 48 条连接全满也只是 768 KiB，而 8 KiB 时下行读写系统调用翻倍，
// 省下的内存不值这个倍率。
func lowMemChunk() int {
	if lowMemMode {
		return 16 << 10
	}
	return 32 << 10
}

// lowMemHeadLimit 是请求/响应头的上限。
func lowMemHeadLimit() int {
	if lowMemMode {
		return 16 << 10
	}
	return 32 << 10
}

// lowMemDrainLimit 是超限请求体排空的上限：排空只是为了保住连接，
// 256 KiB 已经够把常见的小 POST 读完。
func lowMemDrainLimit() int64 {
	if lowMemMode {
		return 256 << 10
	}
	return 1 << 20
}
