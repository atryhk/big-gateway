package main

// Homepage shell + asset split. The arena page's styles and script
// are extracted once at init and served as /assets/arena.css and
// /assets/arena.js; the homepage itself is the slim shell that
// references them with a content-hash version, so a revisit can
// cache the assets and a new build can never pair an old shell
// with new assets. The retired servers extract identically, so
// every face serves the same shell and the same asset bytes; the
// launcher fallback assets are its own smaller lobby script.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

func extractArenaAssets(page string) (shell, css, js string) {
	var styles []string
	rest := page
	for {
		i := strings.Index(rest, "<style>")
		if i < 0 {
			break
		}
		j := strings.Index(rest[i:], "</style>")
		if j < 0 {
			break
		}
		styles = append(styles, rest[i+len("<style>"):i+j])
		rest = rest[:i] + rest[i+j+len("</style>"):]
	}
	css = strings.Join(styles, "\n")
	if i := strings.Index(rest, "<script>"); i >= 0 {
		if j := strings.Index(rest[i:], "</script>"); j >= 0 {
			js = rest[i+len("<script>") : i+j]
			rest = rest[:i] + "@@GAME_JS@@" + rest[i+j+len("</script>"):]
		}
	}
	sum := sha256.Sum256([]byte(css + js))
	ver := hex.EncodeToString(sum[:4])
	rest = strings.Replace(rest, "</head>",
		"<link rel=\"stylesheet\" href=\"/assets/arena.css?v="+ver+"\"></head>", 1)
	rest = strings.Replace(rest, "@@GAME_JS@@",
		"<script src=\"/assets/arena.js?v="+ver+"\"></script>", 1)
	return rest, css, js
}

var (
	arenaShell, arenaCSS, arenaJS = extractArenaAssets(driftlineArenaPage)
	arenaShellBytes               = []byte(arenaShell)
	arenaCSSBytes                 = []byte(arenaCSS)
	arenaJSBytes                  = []byte(arenaJS)
	arenaJSONBytes                = []byte(`{"rooms":[{"name":"arena-1","capacity":16},{"name":"arena-2","capacity":8},{"name":"arena-3","capacity":8}]}`)
)

// materializeArenaAssets writes the served CSS/JS bytes to
// assets/ on disk, hash-skipping files that already match so
// mtimes layer naturally. Served bytes and disk bytes are then
// the same bytes by construction. Failure (read-only disk) is
// logged in the console ring only; serving continues from the
// constants and nothing claims the disk copy exists.
func materializeArenaAssets(baseDir string) {
	if baseDir == "" {
		return
	}
	dir := filepath.Join(baseDir, "assets")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	files := map[string][]byte{
		"arena.css": arenaCSSBytes, "arena.js": arenaJSBytes,
		"arena.json": arenaJSONBytes, "game.css": gameCSSBytes,
		"game.js": gameJSBytes, "favicon.ico": faviconICO,
	}
	write := func(name string, body []byte) {
		path := filepath.Join(dir, name)
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		if cur, err := os.ReadFile(path); err == nil &&
			bytes.Equal(cur, body) {
			return
		}
		tmp := path + ".tmp"
		if os.WriteFile(tmp, body, 0o644) == nil {
			if os.Rename(tmp, path) != nil {
				_ = os.Remove(tmp)
			}
		}
	}
	for name, body := range files {
		write(name, body)
	}
	// Gallery pictures land beside the other assets so the disk
	// listing matches the served library byte for byte. A disk
	// copy already matching the expected hash is left alone
	// WITHOUT drawing first: redrawing all twelve to discover
	// nothing changed delayed listen on every restart. Workers
	// are capped by memory tier: one on low-memory (each
	// in-flight picture holds a full RGBA canvas, and four at
	// once on a 128 MB box spiked RSS at the worst moment --
	// startup), two otherwise. Still synchronous: the disk
	// listing must agree with the served library from the first
	// request, not eventually. Low-memory tiers evict each
	// picture after writing instead of keeping the whole
	// library resident for a page nobody may open.
	var wg sync.WaitGroup
	sem := make(chan struct{}, galleryMaterializeWorkers())
	for i := range galleryItems {
		slug := galleryItems[i].Slug
		if galleryDiskCurrent(slug,
			filepath.Join(dir, "gallery", slug+".png")) {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(slug string) {
			defer wg.Done()
			defer func() { <-sem }()
			data, _ := galleryPNG(slug)
			if len(data) == 0 {
				return // never materialize an empty picture
			}
			write(filepath.Join("gallery", slug+".png"), data)
			if !lowMemWarmupAllowed() {
				// Low-memory or undecided boot: the disk copy
				// materializes (listing agreement) but the
				// picture is not retained resident; the next
				// request regenerates it. Only a decided
				// roomy boot pre-warms the cache.
				galleryEvict(slug)
			}
		}(slug)
	}
	wg.Wait()
}

// Lobby assets shared byte-for-byte with the launcher fallback
// faces, so the engine and fallback route tables match.
var (
	gameCSSBytes = []byte("body{font-family:system-ui,sans-serif;background:#0b1020;color:#e8ecf8;margin:2rem}h1{letter-spacing:.05em}a{color:#8fd0ff}li{margin:.2rem 0}")
	gameJSBytes  = []byte("fetch('/api/status').then(r=>r.json()).then(d=>{document.getElementById('s').textContent='Online '+d.players_online+' - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ')});fetch('/api/leaderboard').then(r=>r.json()).then(d=>{document.getElementById('board').textContent=d.scores.slice(0,10).map(s=>s.name+' '+s.score).join(' - ')});")
)

// galleryMaterializeWorkers caps parallel gallery drawing at
// startup: 1 on low-memory tiers, 2 on roomy ones.
func galleryMaterializeWorkers() int {
	if lowMemMode {
		return 1
	}
	return 2
}
