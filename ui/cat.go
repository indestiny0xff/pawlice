package ui

import (
	"image/color"
)

// Cat is drawn in a 200 x 232 box.
const (
	CatW = 200.0
	CatH = 232.0
)

var (
	colOutline = rgb(0x2A2438)
	colNavy    = rgb(0x27406B)
	colNavyDk  = rgb(0x16284A)
	colGold    = rgb(0xF6C445)
	colGoldDk  = rgb(0xC9971C)
	colPink    = rgb(0xF28B9B)
	colCream   = rgb(0xFFF1DC)
	colWhite   = rgb(0xFFFFFF)
)

// DrawCat draws Officer Whiskers. mood: 1 calm, 2 wary, 3 angry, 4 furious.
// frame (0/1) alternates the siren and the steam for the furious cat.
func DrawCat(c *Canvas, x, y, scale float64, mood, frame int) {
	defer c.Push(x, y, scale)()
	if mood < 1 {
		mood = 1
	}
	if mood > 4 {
		mood = 4
	}
	fur := rgb(0xF4A259)
	furDk := rgb(0xD9822B)
	if mood == 3 {
		fur, furDk = rgb(0xF0914A), rgb(0xCF6F22)
	}
	if mood == 4 {
		fur, furDk = rgb(0xEE6C4D), rgb(0xC4452B)
	}
	shape := func(p *Path, col color.Color) { // filled shape with a dark outline
		c.Stroke(p, 5, colOutline)
		c.Fill(p, col)
	}
	line := func(p *Path, w float64, col color.Color) {
		c.Stroke(p, w+4.5, colOutline)
		c.Stroke(p, w, col)
	}

	// shadow on the ground
	c.Fill(Ellipse(100, 224, 62, 7), rgba(0x000000, 40))

	// tail
	tw := 12.0
	if mood >= 3 {
		tw = 17
	}
	tail := (&Path{}).M(138, 208).C(190, 216, 198, 172, 178, 150)
	line(tail, tw, fur)
	c.Stroke((&Path{}).M(186, 176).L(194, 172), 3, furDk)
	c.Stroke((&Path{}).M(184, 164).L(191, 158), 3, furDk)

	// feet
	shape(Ellipse(78, 219, 17, 9), fur)
	shape(Ellipse(122, 219, 17, 9), fur)

	// body (uniform)
	shape(Ellipse(100, 182, 48, 42), colNavy)
	c.Fill(Ellipse(100, 196, 30, 24), colNavyDk)
	c.Fill(Ellipse(100, 181, 2.6, 2.6), colGold)
	c.Fill(Ellipse(100, 195, 2.6, 2.6), colGold)
	c.Fill(Ellipse(100, 209, 2.6, 2.6), colGold)
	c.Stroke(Star(122, 174, 9), 3, colOutline)
	c.Fill(Star(122, 174, 9), colGold)

	// arms
	shape(Ellipse(146, 186, 10, 18), colNavy)
	shape(Ellipse(146, 203, 8.5, 7.5), fur)
	if mood >= 3 { // left arm raised: "stop right there!"
		line(Line(60, 172, 30, 142), 14, colNavy)
		shape(Ellipse(27, 137, 11, 10), fur)
		c.Fill(Ellipse(27, 138, 4.5, 4), colPink)
	} else {
		shape(Ellipse(54, 186, 10, 18), colNavy)
		shape(Ellipse(54, 203, 8.5, 7.5), fur)
	}

	// ears (behind the head)
	for _, s := range []float64{-1, 1} {
		ax, ay, bx, by, cx, cy := 100+s*62, 88.0, 100+s*60, 26.0, 100+s*26, 60.0
		if mood >= 3 { // flattened, angry ears
			ax, ay, bx, by, cx, cy = 100+s*64, 94, 100+s*82, 42, 100+s*30, 62
		}
		shape(Poly(ax, ay, bx, by, cx, cy), fur)
		gx, gy := (ax+bx+cx)/3, (ay+by+cy)/3
		in := func(px, py float64) (float64, float64) { return gx + (px-gx)*0.5, gy + (py-gy)*0.5 }
		a1, a2 := in(ax, ay)
		b1, b2 := in(bx, by)
		c1, c2 := in(cx, cy)
		c.Fill(Poly(a1, a2, b1, b2, c1, c2), colPink)
	}

	// head
	shape(Ellipse(100, 104, 62, 50), fur)
	for _, s := range []float64{-1, 1} { // cheek stripes
		c.Stroke(Line(100+s*60, 100, 100+s*47, 103), 3.2, furDk)
		c.Stroke(Line(100+s*60, 111, 100+s*49, 112), 3.2, furDk)
	}
	c.Fill(Ellipse(100, 127, 25, 17), colCream)

	// police cap
	crown := (&Path{}).M(64, 58).C(52, 14, 148, 14, 136, 58).Z()
	shape(crown, colNavy)
	if mood == 4 { // siren
		sir := rgb(0xFF3B3B)
		if frame == 1 {
			sir = rgb(0x3B82FF)
		}
		c.Fill(Ellipse(100, 17, 26, 17), color.NRGBA{sir.R, sir.G, sir.B, 70})
		shape((&Path{}).M(90, 27).C(90, 8, 110, 8, 110, 27).Z(), sir)
		c.Fill(Ellipse(96, 17, 2.5, 4), rgba(0xFFFFFF, 170))
		for _, s := range []float64{-1, 1} {
			c.Stroke(Line(100+s*17, 13, 100+s*25, 8), 2.4, sir)
			c.Stroke(Line(100+s*19, 22, 100+s*29, 22), 2.4, sir)
		}
	}
	shape(RRect(61, 49, 78, 13, 4), colNavyDk)
	for i := 0; i < 9; i++ {
		if i%2 == 0 {
			c.Rect(65+float64(i)*8, 53, 5, 5, colWhite)
		}
	}
	shape((&Path{}).M(56, 62).Q(100, 82, 144, 62).Q(100, 68, 56, 62).Z(), rgb(0x15141C))
	c.Stroke(Ellipse(100, 39, 8.5, 8.5), 3, colOutline)
	c.Fill(Ellipse(100, 39, 8.5, 8.5), colGold)
	c.Fill(Star(100, 39, 5.5), colGoldDk)

	// eyes
	ey := 103.0
	for _, s := range []float64{-1, 1} {
		ex := 100 + s*25
		white := color.Color(colWhite)
		if mood == 4 {
			white = rgb(0xFFE066)
		}
		shape(Ellipse(ex, ey, 13, 14), white)
		// pupil
		prx, pry, pdx, pdy := 7.0, 9.0, -1.0, 0.0
		switch mood {
		case 2:
			prx, pry, pdx, pdy = 6.5, 8, -4.5, 1.5
		case 3:
			prx, pry, pdx, pdy = 5.2, 7, -2, 3
		case 4:
			prx, pry, pdx, pdy = 2.6, 8.5, -1, 3
		}
		c.Fill(Ellipse(ex+pdx, ey+pdy, prx, pry), rgb(0x15141C))
		if mood <= 3 {
			c.Fill(Ellipse(ex+pdx+2.6, ey+pdy-3.2, 2.4, 2.4), colWhite)
		}
		// lids and brows
		xo, xi := ex+s*15, ex-s*15 // outer and inner corner
		switch mood {
		case 2:
			yl := ey - 5.0
			if s > 0 {
				yl = ey - 8 // one eyebrow raised
			}
			c.Fill(Poly(xo, ey-20, xi, ey-20, xi, yl, xo, yl), fur)
			c.Stroke(Line(xo-s*1, yl, xi+s*1, yl), 3, colOutline)
			if s > 0 {
				c.Stroke((&Path{}).M(ex-10, ey-23).Q(ex+2, ey-30, ex+13, ey-22), 3.4, colOutline)
			} else {
				c.Stroke(Line(ex-12, ey-19, ex+11, ey-18), 3.4, colOutline)
			}
		case 3, 4:
			yo, yi, bw := ey-12.0, ey-1.0, 5.0
			if mood == 4 {
				yo, yi, bw = ey-14, ey+2, 6.5
			}
			c.Fill(Poly(xo, ey-22, xi, ey-22, xi, yi, xo, yo), fur)
			c.Stroke(Line(xo+s*2, yo-1, xi-s*1, yi), bw, colOutline)
		}
	}

	// whiskers
	for _, s := range []float64{-1, 1} {
		ends := [][2]float64{{80, 119}, {83, 128}, {79, 137}}
		if mood == 4 {
			ends = [][2]float64{{80, 110}, {86, 126}, {80, 142}}
		}
		for _, e := range ends {
			c.Stroke(Line(100+s*40, 126, 100+s*e[0], e[1]), 1.7, colOutline)
		}
	}

	// nose
	c.Stroke(Poly(94, 117, 106, 117, 100, 124), 2.4, colOutline)
	c.Fill(Poly(94, 117, 106, 117, 100, 124), colPink)

	// mouth
	switch mood {
	case 1:
		c.Stroke((&Path{}).M(100, 124).L(100, 128).Q(94, 137, 87, 130), 2.4, colOutline)
		c.Stroke((&Path{}).M(100, 128).Q(106, 137, 113, 130), 2.4, colOutline)
		c.Fill(Ellipse(56, 122, 8, 5), rgba(0xF28B9B, 120))
		c.Fill(Ellipse(144, 122, 8, 5), rgba(0xF28B9B, 120))
	case 2:
		c.Stroke((&Path{}).M(100, 124).L(100, 129), 2.4, colOutline)
		c.Stroke((&Path{}).M(88, 133).Q(100, 128, 112, 134), 2.6, colOutline)
	case 3:
		c.Stroke((&Path{}).M(100, 124).L(100, 128), 2.4, colOutline)
		c.Stroke((&Path{}).M(86, 138).Q(100, 124, 114, 138), 3, colOutline)
	case 4:
		m := (&Path{}).M(83, 130).Q(100, 122, 117, 130).Q(114, 145, 100, 145).Q(86, 145, 83, 130).Z()
		shape(m, rgb(0x5A1620))
		c.Fill(Ellipse(100, 141, 8, 3.5), rgb(0xE2586B))
		c.Fill(Poly(88, 128.5, 95, 127, 92, 137), colWhite)
		c.Fill(Poly(105, 127, 112, 128.5, 108, 137), colWhite)
	}

	// extras
	switch mood {
	case 2:
		c.Text(170, 4, "?", Font{Size: 34, Bold: true}, colOutline)
		c.Text(168.5, 2.5, "?", Font{Size: 34, Bold: true}, rgb(0xF4A100))
	case 3, 4:
		red := rgb(0xE63946)
		cx, cy := 150.0, 78.0
		for _, d := range [][2]float64{{1, 1}, {-1, 1}, {1, -1}, {-1, -1}} {
			p := (&Path{}).M(cx+d[0]*3, cy+d[1]*10).Q(cx+d[0]*3, cy+d[1]*3, cx+d[0]*10, cy+d[1]*3)
			c.Stroke(p, 5.2, colOutline)
			c.Stroke(p, 2.8, red)
		}
	}
	if mood == 4 { // steam
		dy := 0.0
		if frame == 1 {
			dy = -5
		}
		for _, s := range []float64{-1, 1} {
			for i, r := range []float64{6.5, 5, 3.5} {
				c.Fill(Ellipse(100+s*(88+float64(i)*5), 34+dy-float64(i)*11, r, r), rgba(0xFFFFFF, 235))
				c.Stroke(Ellipse(100+s*(88+float64(i)*5), 34+dy-float64(i)*11, r, r), 1.4, rgba(0x2A2438, 150))
			}
		}
	}
}
