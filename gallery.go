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

var (
	galleryOnce  sync.Once
	galleryBytes map[string][]byte
)

// galleryPNG returns the encoded PNG for one item, generating the
// whole library once on first use.
func galleryPNG(slug string) ([]byte, *galleryItem) {
	galleryOnce.Do(func() {
		galleryBytes = map[string][]byte{}
		for i := range galleryItems {
			galleryBytes[galleryItems[i].Slug] = drawGalleryItem(&galleryItems[i])
		}
	})
	for i := range galleryItems {
		if galleryItems[i].Slug == slug {
			return galleryBytes[slug], &galleryItems[i]
		}
	}
	return nil, nil
}

// galleryTotalBytes is the real served/disk size of the library.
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
	// Vertical gradient sky.
	for y := 0; y < it.H; y++ {
		f := float64(y) / float64(it.H)
		c := color.RGBA{
			uint8(float64(pal[0].R) + f*float64(int(pal[1].R)-int(pal[0].R))),
			uint8(float64(pal[0].G) + f*float64(int(pal[1].G)-int(pal[0].G))),
			uint8(float64(pal[0].B) + f*float64(int(pal[1].B)-int(pal[0].B))),
			255}
		for x := 0; x < it.W; x++ {
			img.SetRGBA(x, y, c)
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
				d := math.Hypot(float64(x-cx), float64(y-cy)) / float64(rad)
				if d >= 1 {
					continue
				}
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
		"<link rel=\"stylesheet\" href=\"/assets/game.css\"></head><body>" +
		"<h1>Driftline gallery</h1>" +
		"<p>Arena scenes and wallpapers drawn by the server. " +
		"Click a picture for the original, or download it.</p>")
	fmt.Fprintf(&b, "<p>%d pictures, %d bytes in total. Page %d of %d.</p>",
		len(galleryItems), galleryTotalBytes(), page, pages)
	start := (page - 1) * galleryPerPage
	end := start + galleryPerPage
	if end > len(galleryItems) {
		end = len(galleryItems)
	}
	for _, it := range galleryItems[start:end] {
		data, _ := galleryPNG(it.Slug)
		fmt.Fprintf(&b, "<figure><a href=\"/gallery/img/%s.png\">"+
			"<img src=\"/gallery/img/%s.png\" alt=\"%s\" width=\"240\"></a>"+
			"<figcaption>%s (%s, %dx%d, %d bytes) - "+
			"<a href=\"/gallery/download/%s.png\">Download original</a>"+
			"</figcaption></figure>",
			it.Slug, it.Slug, it.Title, it.Title, it.Kind,
			it.W, it.H, len(data), it.Slug)
	}
	b.WriteString("<p>")
	for p := 1; p <= pages; p++ {
		fmt.Fprintf(&b, "<a href=\"/gallery/%d\">%d</a> ", p, p)
	}
	b.WriteString("</p><p><a href=\"/\">Play</a> - " +
		"<a href=\"/spectate\">Spectate</a> - " +
		"<a href=\"/media\">Media</a> - " +
		"<a href=\"/leaderboard\">Leaderboard</a></p></body></html>")
	return b.String()
}
