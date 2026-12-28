// Package ui draws everything Pawlice shows: the cat, his speech bubble, the
// setup wizard and the notebook. Drawing is done in pure Go into an image and
// then handed to Windows, so there is no GUI toolkit to install.
package ui

import (
	"image"
	"image/color"
	"image/draw"
	"math"
	"os"
	"strings"
	"sync"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"
)

// Canvas is a drawing surface measured in "design units" (1 unit = 1 pixel at
// 100% display scaling).
type Canvas struct {
	Img       *image.RGBA
	S         float64 // pixels per unit
	ox, oy, k float64
	ras       vector.Rasterizer
}

// NewCanvas makes a transparent canvas of w x h units.
func NewCanvas(w, h, scale float64) *Canvas {
	return &Canvas{Img: image.NewRGBA(image.Rect(0, 0, int(math.Ceil(w*scale)), int(math.Ceil(h*scale)))), S: scale, k: 1}
}

// Push moves and scales the coordinate system; call the result to go back.
func (c *Canvas) Push(x, y, k float64) func() {
	ox, oy, ok := c.ox, c.oy, c.k
	c.ox, c.oy, c.k = c.ox+x*c.k, c.oy+y*c.k, c.k*k
	return func() { c.ox, c.oy, c.k = ox, oy, ok }
}

func (c *Canvas) px(x, y float64) (float64, float64) {
	return (x*c.k + c.ox) * c.S, (y*c.k + c.oy) * c.S
}

func rgb(hex uint32) color.NRGBA {
	return color.NRGBA{uint8(hex >> 16), uint8(hex >> 8), uint8(hex), 255}
}
func rgba(hex uint32, a uint8) color.NRGBA {
	return color.NRGBA{uint8(hex >> 16), uint8(hex >> 8), uint8(hex), a}
}

// Clear fills the whole canvas.
func (c *Canvas) Clear(col color.Color) {
	draw.Draw(c.Img, c.Img.Bounds(), image.NewUniform(col), image.Point{}, draw.Src)
}

// ---------------------------------------------------------------- paths

type seg struct {
	op byte // M L Q C Z
	p  [6]float64
}

// Path is a vector outline.
type Path struct{ segs []seg }

func (p *Path) M(x, y float64) *Path { p.segs = append(p.segs, seg{'M', [6]float64{x, y}}); return p }
func (p *Path) L(x, y float64) *Path { p.segs = append(p.segs, seg{'L', [6]float64{x, y}}); return p }
func (p *Path) Q(cx, cy, x, y float64) *Path {
	p.segs = append(p.segs, seg{'Q', [6]float64{cx, cy, x, y}})
	return p
}
func (p *Path) C(ax, ay, bx, by, x, y float64) *Path {
	p.segs = append(p.segs, seg{'C', [6]float64{ax, ay, bx, by, x, y}})
	return p
}
func (p *Path) Z() *Path { p.segs = append(p.segs, seg{op: 'Z'}); return p }

// Ellipse outline.
func Ellipse(cx, cy, rx, ry float64) *Path {
	const k = 0.5522847498
	p := &Path{}
	p.M(cx+rx, cy)
	p.C(cx+rx, cy+k*ry, cx+k*rx, cy+ry, cx, cy+ry)
	p.C(cx-k*rx, cy+ry, cx-rx, cy+k*ry, cx-rx, cy)
	p.C(cx-rx, cy-k*ry, cx-k*rx, cy-ry, cx, cy-ry)
	p.C(cx+k*rx, cy-ry, cx+rx, cy-k*ry, cx+rx, cy)
	return p.Z()
}

// RRect is a rounded rectangle.
func RRect(x, y, w, h, r float64) *Path {
	if r > w/2 {
		r = w / 2
	}
	if r > h/2 {
		r = h / 2
	}
	p := &Path{}
	if r <= 0 {
		return p.M(x, y).L(x+w, y).L(x+w, y+h).L(x, y+h).Z()
	}
	p.M(x+r, y).L(x+w-r, y).Q(x+w, y, x+w, y+r)
	p.L(x+w, y+h-r).Q(x+w, y+h, x+w-r, y+h)
	p.L(x+r, y+h).Q(x, y+h, x, y+h-r)
	p.L(x, y+r).Q(x, y, x+r, y)
	return p.Z()
}

// Poly is a closed polygon from x,y pairs.
func Poly(pts ...float64) *Path {
	p := &Path{}
	for i := 0; i+1 < len(pts); i += 2 {
		if i == 0 {
			p.M(pts[i], pts[i+1])
		} else {
			p.L(pts[i], pts[i+1])
		}
	}
	return p.Z()
}

// Line is an open polyline from x,y pairs.
func Line(pts ...float64) *Path {
	p := &Path{}
	for i := 0; i+1 < len(pts); i += 2 {
		if i == 0 {
			p.M(pts[i], pts[i+1])
		} else {
			p.L(pts[i], pts[i+1])
		}
	}
	return p
}

// Star is a five-pointed star.
func Star(cx, cy, r float64) *Path {
	var pts []float64
	for i := 0; i < 10; i++ {
		rr := r
		if i%2 == 1 {
			rr = r * 0.45
		}
		a := -math.Pi/2 + float64(i)*math.Pi/5
		pts = append(pts, cx+rr*math.Cos(a), cy+rr*math.Sin(a))
	}
	return Poly(pts...)
}

type pt struct{ x, y float64 }

// flatten converts the path to pixel-space polylines.
func (c *Canvas) flatten(p *Path) (lines [][]pt, closed []bool) {
	var cur []pt
	var last pt
	end := func(z bool) {
		if len(cur) > 1 {
			lines = append(lines, cur)
			closed = append(closed, z)
		}
		cur = nil
	}
	for _, s := range p.segs {
		switch s.op {
		case 'M':
			end(false)
			x, y := c.px(s.p[0], s.p[1])
			last = pt{x, y}
			cur = []pt{last}
		case 'L':
			x, y := c.px(s.p[0], s.p[1])
			last = pt{x, y}
			cur = append(cur, last)
		case 'Q':
			cx, cy := c.px(s.p[0], s.p[1])
			x, y := c.px(s.p[2], s.p[3])
			for i := 1; i <= 14; i++ {
				t := float64(i) / 14
				u := 1 - t
				cur = append(cur, pt{u*u*last.x + 2*u*t*cx + t*t*x, u*u*last.y + 2*u*t*cy + t*t*y})
			}
			last = pt{x, y}
		case 'C':
			ax, ay := c.px(s.p[0], s.p[1])
			bx, by := c.px(s.p[2], s.p[3])
			x, y := c.px(s.p[4], s.p[5])
			for i := 1; i <= 16; i++ {
				t := float64(i) / 16
				u := 1 - t
				cur = append(cur, pt{
					u*u*u*last.x + 3*u*u*t*ax + 3*u*t*t*bx + t*t*t*x,
					u*u*u*last.y + 3*u*u*t*ay + 3*u*t*t*by + t*t*t*y})
			}
			last = pt{x, y}
		case 'Z':
			end(true)
		}
	}
	end(false)
	return
}

func (c *Canvas) rasterize(polys [][]pt, col color.Color) {
	minx, miny, maxx, maxy := math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)
	for _, pl := range polys {
		for _, q := range pl {
			minx, miny = math.Min(minx, q.x), math.Min(miny, q.y)
			maxx, maxy = math.Max(maxx, q.x), math.Max(maxy, q.y)
		}
	}
	if math.IsInf(minx, 0) {
		return
	}
	box := image.Rect(int(math.Floor(minx))-1, int(math.Floor(miny))-1, int(math.Ceil(maxx))+1, int(math.Ceil(maxy))+1).Intersect(c.Img.Bounds())
	if box.Empty() {
		return
	}
	r := &c.ras
	r.Reset(box.Dx(), box.Dy())
	r.DrawOp = draw.Over
	dx, dy := float64(box.Min.X), float64(box.Min.Y)
	for _, pl := range polys {
		for i, q := range pl {
			if i == 0 {
				r.MoveTo(float32(q.x-dx), float32(q.y-dy))
			} else {
				r.LineTo(float32(q.x-dx), float32(q.y-dy))
			}
		}
		r.ClosePath()
	}
	r.Draw(c.Img, box, image.NewUniform(col), image.Point{})
}

// Fill paints the inside of a path.
func (c *Canvas) Fill(p *Path, col color.Color) {
	lines, _ := c.flatten(p)
	c.rasterize(lines, col)
}

// Stroke paints the outline of a path with round joins and caps.
func (c *Canvas) Stroke(p *Path, width float64, col color.Color) {
	lines, closed := c.flatten(p)
	hw := width * c.k * c.S / 2
	if hw < 0.35 {
		hw = 0.35
	}
	var polys [][]pt
	dot := func(q pt) {
		const n = 12
		pl := make([]pt, n)
		for i := 0; i < n; i++ {
			a := 2 * math.Pi * float64(i) / n
			pl[i] = pt{q.x + hw*math.Cos(a), q.y + hw*math.Sin(a)}
		}
		polys = append(polys, pl)
	}
	for li, pl := range lines {
		if closed[li] {
			pl = append(pl, pl[0])
		}
		for i, q := range pl {
			dot(q)
			if i == 0 {
				continue
			}
			a := pl[i-1]
			dx, dy := q.x-a.x, q.y-a.y
			l := math.Hypot(dx, dy)
			if l < 1e-6 {
				continue
			}
			nx, ny := -dy/l*hw, dx/l*hw
			polys = append(polys, []pt{{a.x - nx, a.y - ny}, {q.x - nx, q.y - ny}, {q.x + nx, q.y + ny}, {a.x + nx, a.y + ny}})
		}
	}
	c.rasterize(polys, col)
}

// Rect fills a plain rectangle.
func (c *Canvas) Rect(x, y, w, h float64, col color.Color) { c.Fill(RRect(x, y, w, h, 0), col) }

// ----------------------------------------------------------------- text

// Font describes a text style. Size is in units.
type Font struct {
	Size float64
	Bold bool
	Mono bool
}

var (
	fontMu    sync.Mutex
	fontFiles = map[[2]bool]*opentype.Font{}
	faces     = map[faceKey]font.Face{}
)

type faceKey struct {
	bold, mono bool
	px         int // size in 1/4 pixel
}

func loadFont(bold, mono bool) *opentype.Font {
	key := [2]bool{bold, mono}
	if f, ok := fontFiles[key]; ok {
		return f
	}
	fallback := goregular.TTF
	switch {
	case mono:
		fallback = gomono.TTF
	case bold:
		fallback = gobold.TTF
	}
	var f *opentype.Font
	for _, p := range fontPaths(bold, mono) {
		if b, err := os.ReadFile(p); err == nil {
			if f, _ = opentype.Parse(b); f != nil {
				break
			}
		}
	}
	if f == nil {
		f, _ = opentype.Parse(fallback)
	}
	fontFiles[key] = f
	return f
}

func (c *Canvas) face(f Font) font.Face {
	fontMu.Lock()
	defer fontMu.Unlock()
	px := f.Size * c.k * c.S
	key := faceKey{f.Bold, f.Mono, int(px*4 + 0.5)}
	if fc, ok := faces[key]; ok {
		return fc
	}
	fc, err := opentype.NewFace(loadFont(f.Bold, f.Mono), &opentype.FaceOptions{Size: float64(key.px) / 4, DPI: 72, Hinting: font.HintingFull})
	if err != nil {
		return nil
	}
	faces[key] = fc
	return fc
}

// TextW measures a string, in units.
func (c *Canvas) TextW(s string, f Font) float64 {
	fc := c.face(f)
	if fc == nil {
		return 0
	}
	return float64(textAdvance(fc, s)) / 64 / (c.k * c.S)
}

// Text draws one line; (x, y) is its top-left corner.
func (c *Canvas) Text(x, y float64, s string, f Font, col color.Color) {
	fc := c.face(f)
	if fc == nil {
		return
	}
	X, Y := c.px(x, y)
	asc := f.Size * c.k * c.S * 0.98
	d := font.Drawer{Dst: c.Img, Src: image.NewUniform(col), Face: fc,
		Dot: fixed.Point26_6{X: fixed.Int26_6(X * 64), Y: fixed.Int26_6((Y + asc) * 64)}}
	// One letter at a time, each at its own plain width. The library's
	// pair-by-pair tightening ("kerning") is far too strong with the Windows
	// fonts at small sizes: "Ye", "To", "Ty", "AV" ended up on top of each other.
	for _, r := range s {
		dr, mask, maskp, adv, ok := fc.Glyph(d.Dot, r)
		if !ok {
			continue
		}
		draw.DrawMask(d.Dst, dr, d.Src, image.Point{}, mask, maskp, draw.Over)
		d.Dot.X += adv
	}
}

// textAdvance is the width of a string drawn that way.
func textAdvance(fc font.Face, s string) fixed.Int26_6 {
	var w fixed.Int26_6
	for _, r := range s {
		if adv, ok := fc.GlyphAdvance(r); ok {
			w += adv
		}
	}
	return w
}

// TextC draws one line centred on x.
func (c *Canvas) TextC(x, y float64, s string, f Font, col color.Color) {
	c.Text(x-c.TextW(s, f)/2, y, s, f, col)
}

// Wrap splits text into lines no wider than w. Long unbroken strings (command
// lines) are cut where needed. If the text needs more than max lines, the
// last one ends with an ellipsis.
func (c *Canvas) Wrap(s string, f Font, w float64, max int) []string {
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		cur := ""
		flush := func() {
			if cur != "" {
				lines = append(lines, cur)
				cur = ""
			}
		}
		for _, word := range words {
			try := word
			if cur != "" {
				try = cur + " " + word
			}
			if c.TextW(try, f) <= w {
				cur = try
				continue
			}
			flush()
			for c.TextW(word, f) > w { // break a very long word
				r := []rune(word)
				n := len(r)
				for n > 1 && c.TextW(string(r[:n]), f) > w {
					n -= 1 + n/24
				}
				if n < 1 {
					n = 1
				}
				lines = append(lines, string(r[:n]))
				word = string(r[n:])
			}
			cur = word
		}
		flush()
	}
	if max > 0 && len(lines) > max {
		lines = lines[:max]
		r := []rune(lines[max-1])
		for len(r) > 1 && c.TextW(string(r)+"…", f) > w {
			r = r[:len(r)-1]
		}
		lines[max-1] = strings.TrimRight(string(r), " ") + "…"
	}
	return lines
}

// Para draws wrapped text and returns the height used.
func (c *Canvas) Para(x, y, w float64, s string, f Font, col color.Color, lineH float64, max int) float64 {
	lines := c.Wrap(s, f, w, max)
	for i, l := range lines {
		c.Text(x, y+float64(i)*lineH, l, f, col)
	}
	return float64(len(lines)) * lineH
}

// BGRA returns the pixels in the byte order Windows wants.
func (c *Canvas) BGRA() []byte {
	src := c.Img.Pix
	out := make([]byte, len(src))
	for i := 0; i+3 < len(src); i += 4 {
		out[i], out[i+1], out[i+2], out[i+3] = src[i+2], src[i+1], src[i], src[i+3]
	}
	return out
}
