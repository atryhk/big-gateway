package main

// Gallery: real Driftline artwork (arena scenes and wallpapers)
// drawn in code and encoded as PNG. The same bytes are served at
// /gallery/img/<slug>.png, offered as downloads, and materialized
// under assets/gallery/ at startup, so the disk listing and the
// served library agree byte for byte. No external images, no
// placeholder art: every picture is generated from the game's own
// palette and ship/enemy shapes with a per-scene seed.

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type galleryItem struct {
	Slug  string
	Title string
	Kind  string // scene | wallpaper
	W, H  int
	Seed  uint32
	Hue   int // palette rotation 0..5
}

var galleryItems = []galleryItem{
	{"arena-dawn", "Arena dawn patrol", "scene", 480, 640, 11, 0},
	{"falcon-run", "Falcon run", "scene", 480, 640, 23, 1},
	{"wraith-drift", "Wraith drift", "scene", 480, 640, 37, 2},
	{"titan-wall", "Titan wall", "scene", 480, 640, 41, 3},
	{"capital-approach", "Capital ship approach", "scene", 480, 640, 53, 4},
	{"bomb-away", "Bomb away", "scene", 480, 640, 67, 5},
	{"wallpaper-nebula", "Nebula wallpaper", "wallpaper", 960, 540, 71, 0},
	{"wallpaper-formation", "Formation wallpaper", "wallpaper", 960, 540, 83, 1},
	{"wallpaper-capital", "Capital wallpaper", "wallpaper", 960, 540, 97, 2},
	{"wallpaper-asteroids", "Asteroid field wallpaper", "wallpaper", 960, 540, 103, 3},
	{"wallpaper-dusk", "Dusk patrol wallpaper", "wallpaper", 960, 540, 113, 4},
	{"wallpaper-victory", "Victory lap wallpaper", "wallpaper", 960, 540, 127, 5},
}

const galleryPerPage = 6

// Per-item lazy generation. The old sync.Once generated all
// twelve pictures on first use -- including for an unknown slug,
// so one 404 probe paid the whole library's cold cost, and the
// first real visitor blocked on eleven pictures they did not ask
// for. Now a request generates only its own picture; a background
// warm-up fills the rest shortly after boot so the page total is
// normally ready without ever blocking startup or a request on
// the full set.
type galleryCacheEntry struct {
	once sync.Once
	// Atomic: the warm-up goroutine publishes while page renders
	// read the ready set; a plain field would data-race.
	data atomic.Pointer[[]byte]
}

var galleryCache = make([]galleryCacheEntry, len(galleryItems))

func init() {
	go func() {
		// Let boot finish first; warm-up is a courtesy, not a
		// startup dependency. One picture at a time with a
		// breather keeps a 128 MB box responsive meanwhile.
		time.Sleep(2 * time.Second)
		for i := range galleryItems {
			galleryPNG(galleryItems[i].Slug)
			time.Sleep(50 * time.Millisecond)
		}
	}()
}

// galleryPNG returns the encoded PNG for one item, generating
// only that item on first use. Unknown slugs generate nothing.
// The returned slice is shared and read-only.
func galleryPNG(slug string) ([]byte, *galleryItem) {
	for i := range galleryItems {
		if galleryItems[i].Slug == slug {
			entry := &galleryCache[i]
			entry.once.Do(func() {
				data := drawGalleryItem(&galleryItems[i])
				entry.data.Store(&data)
			})
			return *entry.data.Load(), &galleryItems[i]
		}
	}
	return nil, nil
}

// galleryCachedTotal sums only already-generated pictures and
// reports how many are ready, so a cold page can stay honest
// instead of blocking on (or inventing) the full total.
func galleryCachedTotal() (total, ready int) {
	for i := range galleryCache {
		if data := galleryCache[i].data.Load(); data != nil {
			total += len(*data)
			ready++
		}
	}
	return total, ready
}

// galleryTotalBytes is the real served/disk size of the library.
// It generates whatever is missing; request paths that must not
// block use galleryCachedTotal instead.
func galleryTotalBytes() int {
	total := 0
	for i := range galleryItems {
		b, _ := galleryPNG(galleryItems[i].Slug)
		total += len(b)
	}
	return total
}

type galleryRNG struct{ s uint32 }

func (r *galleryRNG) next() uint32 {
	r.s ^= r.s << 13
	r.s ^= r.s >> 17
	r.s ^= r.s << 5
	return r.s
}
func (r *galleryRNG) intn(n int) int { return int(r.next() % uint32(n)) }

var galleryPalettes = [][3]color.RGBA{
	{{10, 18, 38, 255}, {24, 64, 110, 255}, {117, 228, 255, 255}},
	{{16, 10, 40, 255}, {70, 40, 120, 255}, {255, 158, 94, 255}},
	{{6, 26, 30, 255}, {16, 90, 92, 255}, {140, 255, 210, 255}},
	{{34, 12, 20, 255}, {110, 36, 52, 255}, {255, 209, 121, 255}},
	{{12, 16, 48, 255}, {44, 52, 140, 255}, {190, 200, 255, 255}},
	{{24, 20, 8, 255}, {96, 74, 24, 255}, {255, 240, 170, 255}},
}

func drawGalleryItem(it *galleryItem) []byte {
	img := image.NewRGBA(image.Rect(0, 0, it.W, it.H))
	pal := galleryPalettes[it.Hue%len(galleryPalettes)]
	// Vertical gradient sky: one colour per row, written straight
	// into Pix (SetRGBA per pixel was the cold-generation cost).
	for y := 0; y < it.H; y++ {
		f := float64(y) / float64(it.H)
		c := color.RGBA{
			uint8(float64(pal[0].R) + f*float64(int(pal[1].R)-int(pal[0].R))),
			uint8(float64(pal[0].G) + f*float64(int(pal[1].G)-int(pal[0].G))),
			uint8(float64(pal[0].B) + f*float64(int(pal[1].B)-int(pal[0].B))),
			255}
		row := img.Pix[y*img.Stride : y*img.Stride+it.W*4]
		for x := 0; x < it.W; x++ {
			row[x*4], row[x*4+1], row[x*4+2], row[x*4+3] = c.R, c.G, c.B, 255
		}
	}
	rng := &galleryRNG{s: it.Seed*2654435761 + 97}
	// Nebula blobs: soft radial glows in the accent colour.
	for i := 0; i < 5; i++ {
		cx, cy := rng.intn(it.W), rng.intn(it.H)
		rad := 60 + rng.intn(140)
		for y := cy - rad; y < cy+rad; y++ {
			if y < 0 || y >= it.H {
				continue
			}
			for x := cx - rad; x < cx+rad; x++ {
				if x < 0 || x >= it.W {
					continue
				}
				dx, dy := x-cx, y-cy
				if dx*dx+dy*dy >= rad*rad {
					continue
				}
				d := math.Sqrt(float64(dx*dx+dy*dy)) / float64(rad)
				a := (1 - d) * 0.16
				old := img.RGBAAt(x, y)
				img.SetRGBA(x, y, color.RGBA{
					uint8(float64(old.R) + a*float64(pal[2].R)),
					uint8(float64(old.G) + a*float64(pal[2].G)),
					uint8(float64(old.B) + a*float64(pal[2].B)), 255})
			}
		}
	}
	// Stars.
	for i := 0; i < it.W*it.H/900; i++ {
		x, y := rng.intn(it.W), rng.intn(it.H)
		b := uint8(140 + rng.intn(115))
		img.SetRGBA(x, y, color.RGBA{b, b, 255, 255})
		if rng.intn(4) == 0 && x+1 < it.W {
			img.SetRGBA(x+1, y, color.RGBA{b / 2, b / 2, 200, 255})
		}
	}
	// Enemy drones: small diamonds scattered in the upper field.
	drone := color.RGBA{255, 110, 110, 255}
	for i := 0; i < 9; i++ {
		drawDiamond(img, rng.intn(it.W), rng.intn(it.H*2/3), 7+rng.intn(9), drone)
	}
	// Capital ship silhouette on capital scenes, a ringed planet else.
	if strings.Contains(it.Slug, "capital") {
		drawCapital(img, it.W/2, it.H/4, it.W/3)
	} else {
		drawPlanet(img, it.W*3/4, it.H/5, it.W/9, pal[2])
	}
	// Player ship near the bottom with engine flame and shots.
	sx, sy := it.W/2, it.H*4/5
	drawShip(img, sx, sy, it.W/14, pal[2])
	shot := color.RGBA{255, 240, 170, 255}
	for i := -1; i <= 1; i++ {
		for y := sy - it.H/3; y < sy-30; y += 26 {
			for dy := 0; dy < 12; dy++ {
				if y+dy >= 0 {
					img.SetRGBA(sx+i*it.W/18, y+dy, shot)
				}
			}
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func drawDiamond(img *image.RGBA, cx, cy, r int, c color.RGBA) {
	for y := -r; y <= r; y++ {
		w := r - abs(y)
		for x := -w; x <= w; x++ {
			px, py := cx+x, cy+y
			if image.Pt(px, py).In(img.Bounds()) {
				img.SetRGBA(px, py, c)
			}
		}
	}
}

func drawShip(img *image.RGBA, cx, cy, r int, accent color.RGBA) {
	body := color.RGBA{232, 238, 247, 255}
	// Flame.
	for y := 0; y < r; y++ {
		w := r/2 - y/2
		for x := -w; x <= w; x++ {
			px, py := cx+x, cy+r+y
			if image.Pt(px, py).In(img.Bounds()) {
				img.SetRGBA(px, py, color.RGBA{255, uint8(160 - y*2), 60, 255})
			}
		}
	}
	// Wings and hull (upward triangle with notched base).
	for y := -r; y <= r; y++ {
		w := (y + r) * r / (2 * r)
		for x := -w; x <= w; x++ {
			px, py := cx+x, cy+y
			if image.Pt(px, py).In(img.Bounds()) {
				img.SetRGBA(px, py, body)
			}
		}
	}
	drawDiamond(img, cx, cy, r/3, accent)
}

func drawCapital(img *image.RGBA, cx, cy, w int) {
	hull := color.RGBA{70, 84, 110, 255}
	dark := color.RGBA{44, 54, 74, 255}
	h := w / 4
	for y := -h; y <= h; y++ {
		ww := w - abs(y)*w/(2*h)
		for x := -ww; x <= ww; x++ {
			px, py := cx+x, cy+y
			if image.Pt(px, py).In(img.Bounds()) {
				img.SetRGBA(px, py, hull)
			}
		}
	}
	for x := -w; x <= w; x += 18 {
		for y := -3; y <= 3; y++ {
			px, py := cx+x, cy+y
			if image.Pt(px, py).In(img.Bounds()) {
				img.SetRGBA(px, py, color.RGBA{255, 209, 121, 255})
			}
		}
	}
	drawDiamond(img, cx, cy-h-14, 16, dark)
}

func drawPlanet(img *image.RGBA, cx, cy, r int, accent color.RGBA) {
	for y := -r; y <= r; y++ {
		for x := -r; x <= r; x++ {
			if x*x+y*y <= r*r {
				px, py := cx+x, cy+y
				if image.Pt(px, py).In(img.Bounds()) {
					shade := 0.55 + 0.45*float64(r-x)/float64(2*r)
					img.SetRGBA(px, py, color.RGBA{
						uint8(float64(accent.R) * shade),
						uint8(float64(accent.G) * shade),
						uint8(float64(accent.B) * shade), 255})
				}
			}
		}
	}
	// Ring.
	for x := -r * 8 / 5; x <= r*8/5; x++ {
		y := x / 5
		for dy := -2; dy <= 2; dy++ {
			px, py := cx+x, cy+y+dy
			if image.Pt(px, py).In(img.Bounds()) &&
				(px-cx)*(px-cx)+(py-cy)*(py-cy) > r*r {
				img.SetRGBA(px, py, color.RGBA{220, 225, 240, 255})
			}
		}
	}
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// galleryPage renders one page of the library with real sizes.
func galleryPage(page int) string {
	pages := (len(galleryItems) + galleryPerPage - 1) / galleryPerPage
	if page < 1 {
		page = 1
	}
	if page > pages {
		page = pages
	}
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
		"<title>Driftline gallery</title>" +
		"<link rel=\"stylesheet\" href=\"/assets/game.css\">")
	// Canonical/prev/next name the clamped page actually served,
	// so /gallery/999 does not pose as a distinct page.
	fmt.Fprintf(&b, "<link rel=\"canonical\" href=\"/gallery/%d\">", page)
	if page > 1 {
		fmt.Fprintf(&b, "<link rel=\"prev\" href=\"/gallery/%d\">", page-1)
	}
	if page < pages {
		fmt.Fprintf(&b, "<link rel=\"next\" href=\"/gallery/%d\">", page+1)
	}
	b.WriteString("</head><body>" +
		"<h1>Driftline gallery</h1>" +
		"<p>Arena scenes and wallpapers drawn by the server. " +
		"Click a picture for the original, or download it.</p>")
	if total, ready := galleryCachedTotal(); ready == len(galleryItems) {
		fmt.Fprintf(&b, "<p>%d pictures, %d bytes in total. Page %d of %d.</p>",
			len(galleryItems), total, page, pages)
	} else {
		// Cold library: per-picture sizes below are real; the
		// grand total is omitted rather than blocking this page
		// on generating every picture, or claiming a partial sum.
		fmt.Fprintf(&b, "<p>%d pictures. Page %d of %d.</p>",
			len(galleryItems), page, pages)
	}
	start := (page - 1) * galleryPerPage
	end := start + galleryPerPage
	if end > len(galleryItems) {
		end = len(galleryItems)
	}
	for _, it := range galleryItems[start:end] {
		data, _ := galleryPNG(it.Slug)
		fmt.Fprintf(&b, "<figure><a href=\"/gallery/img/%s.png\">"+
			"<img src=\"/gallery/img/%s.png\" alt=\"%s\" width=\"240\" height=\"%d\" loading=\"lazy\" decoding=\"async\"></a>"+
			"<figcaption>%s (%s, %dx%d, %d bytes) - "+
			"<a href=\"/gallery/download/%s.png\">Download original</a>"+
			"</figcaption></figure>",
			it.Slug, it.Slug, it.Title, 240*it.H/it.W, it.Title, it.Kind,
			it.W, it.H, len(data), it.Slug)
	}
	b.WriteString("<p>")
	for p := 1; p <= pages; p++ {
		if p == page {
			fmt.Fprintf(&b, "<a href=\"/gallery/%d\" aria-current=\"page\">%d</a> ", p, p)
		} else {
			fmt.Fprintf(&b, "<a href=\"/gallery/%d\">%d</a> ", p, p)
		}
	}
	// Declared, not hidden: the catalogue is the same in every
	// server form, the rendering is each form's own drawing.
	b.WriteString("<p>Rendering may vary slightly between server builds.</p>")
	b.WriteString("</p><p><a href=\"/\">Play</a> - " +
		"<a href=\"/spectate\">Spectate</a> - " +
		"<a href=\"/media\">Media</a> - " +
		"<a href=\"/gallery\">Gallery</a> - " +
		"<a href=\"/leaderboard\">Leaderboard</a> - " +
		"<a href=\"/about\">About</a></p></body></html>")
	return b.String()
}
