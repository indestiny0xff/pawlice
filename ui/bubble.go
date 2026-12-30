package ui

import (
	"image"
	"image/color"
	"math"

	"pawlice/rules"
)

// Style of each alert level.
type levelStyle struct {
	Accent color.NRGBA
	Label  string
}

var levelStyles = [5]levelStyle{
	{rgb(0x8A8F98), "NOTED"},
	{rgb(0x3A86FF), "JUST CHECKING"},
	{rgb(0xE09400), "HMM, SUSPICIOUS"},
	{rgb(0xF3722C), "WATCH OUT"},
	{rgb(0xE63946), "RED ALERT"},
}

var (
	colInk    = rgb(0x1F1B2E)
	colText   = rgb(0x3B3650)
	colMuted  = rgb(0x8B879B)
	colPaper  = rgb(0xFFFDF7)
	colCode   = rgb(0xF1EEE6)
	colGreen  = rgb(0x2E9E5B)
	colBorder = rgb(0xE3DED2)
)

// Choices the user can make on an alert.
const (
	ChoiceDismiss = iota // clicked the cat
	ChoiceYes
	ChoiceNo
	ChoiceAllow // "Always allow": never warn about this again
	choiceCopy  // "Copy": the alert's text goes to the clipboard, the cat stays
)

// Scene is a rendered alert: the picture plus where the clickable parts are
// (in pixels).
type Scene struct {
	Img          *image.RGBA
	Cat, Yes, No image.Rectangle
	Allow        image.Rectangle // "Always allow", when the alert can be silenced
	Copy         image.Rectangle // "Copy"
	Bubble       image.Rectangle // the speech bubble
	Truncated    bool            // some text did not fit and ends with "…"
}

// AlertView says how an alert is drawn.
type AlertView struct {
	Full   bool // every text complete (the mouse rests on the bubble)
	Copied bool // the Copy button was just used
	Static bool // a picture nobody can point at: no Copy button, no hint
}

const (
	bubbleW   = 380.0
	bubblePad = 16.0
	catScale  = 0.92
)

// button draws a pill button and returns its rectangle in pixels.
func button(c *Canvas, x, y, w, h float64, label string, fill, ink color.Color, border color.Color) image.Rectangle {
	c.Fill(RRect(x, y+2, w, h, h/2), rgba(0x000000, 30))
	if border != nil {
		c.Fill(RRect(x-1.5, y-1.5, w+3, h+3, h/2+1.5), border)
	}
	c.Fill(RRect(x, y, w, h, h/2), fill)
	f := Font{Size: 13, Bold: true}
	c.TextC(x+w/2, y+(h-17)/2, label, f, ink)
	x0, y0 := c.px(x, y)
	x1, y1 := c.px(x+w, y+h)
	return image.Rect(int(x0), int(y0), int(math.Ceil(x1)), int(math.Ceil(y1)))
}

// RenderAlert draws the cat and his speech bubble for an alert. more is the
// number of other alerts waiting behind this one.
func RenderAlert(a *rules.Alert, more int, scale float64, frame int) *Scene {
	return RenderAlertView(a, more, scale, frame, AlertView{})
}

// RenderAlertView is RenderAlert with a choice of view.
func RenderAlertView(a *rules.Alert, more int, scale float64, frame int, v AlertView) *Scene {
	lvl := a.Level
	if lvl < 1 {
		lvl = 1
	}
	if lvl > 4 {
		lvl = 4
	}
	st := levelStyles[lvl]
	inner := bubbleW - 2*bubblePad

	fTitle := Font{Size: 16, Bold: true}
	fBody := Font{Size: 12.5}
	fBold := Font{Size: 12.5, Bold: true}
	fCode := Font{Size: 10.5, Mono: true}
	fSmall := Font{Size: 10.5}
	fChip := Font{Size: 10, Bold: true}

	m := NewCanvas(4, 4, scale) // only for measuring
	// Each text has a number of lines in the ordinary view, and a much larger
	// one when the mouse rests on the bubble.
	truncated := false
	wrap := func(s string, f Font, w float64, short, full int) []string {
		all := m.Wrap(s, f, w, full)
		if v.Full || len(all) <= short {
			return all
		}
		truncated = true
		return m.Wrap(s, f, w, short)
	}
	title := wrap(a.Title, fTitle, inner, 3, 8)
	explain := wrap(a.Explain, fBody, inner, 10, 30)
	var evidence []string
	if a.Evidence != "" {
		evidence = wrap(a.Evidence, fCode, inner-16, 4, 26)
	}
	var also []string
	for i, s := range a.Also {
		if !v.Full && i >= 2 {
			truncated = true
			break
		}
		if i >= 6 {
			break
		}
		also = append(also, wrap("+ "+s, fSmall, inner, 1, 4)...)
	}
	advice := wrap(a.Advice, fBody, inner, 6, 20)
	var allow []string
	if a.Allow != nil {
		allow = wrap("Always allow = never warn again about "+a.Allow.Describe(), fSmall, inner, 3, 8)
	}

	h := bubblePad + 20 + 8 // chip
	h += float64(len(title))*21 + 6
	h += float64(len(explain))*17.5 + 8
	if len(evidence) > 0 {
		h += 14 + float64(len(evidence))*14 + 14 + 8
	}
	if len(also) > 0 {
		h += float64(len(also))*15 + 6
	}
	if len(advice) > 0 {
		h += 18 + float64(len(advice))*17.5 + 8
	}
	if a.Fix != nil {
		h += 1 + 10 + 20 + 34 + 8
	}
	if a.Allow != nil {
		if a.Fix == nil {
			h += 1 + 10
		}
		h += 26 + 6 + float64(len(allow))*14 + 6
	}
	h += 16 + bubblePad - 4 // footer

	catH := CatH * catScale
	catW := CatW * catScale
	W := 10 + bubbleW + 16 + catW + 6
	H := math.Max(h+20, catH+14)
	c := NewCanvas(W, H, scale)

	bx, by := 10.0, H-h-12
	if h < catH-30 {
		by = H - h - 34
	}
	catX, catY := 10+bubbleW+14, H-catH-6

	// bubble: shadow, outline, tail, fill
	ty := catY + 128*catScale // tail points at the cat's mouth
	ty = math.Max(by+30, math.Min(by+h-30, ty))
	tail := Poly(bx+bubbleW-4, ty-13, bx+bubbleW+22, ty+2, bx+bubbleW-4, ty+13)
	c.Fill(RRect(bx+3, by+5, bubbleW, h, 18), rgba(0x000000, 45))
	c.Stroke(tail, 5, colOutline)
	c.Fill(RRect(bx-2.5, by-2.5, bubbleW+5, h+5, 20.5), colOutline)
	c.Fill(RRect(bx, by, bubbleW, h, 18), colPaper)
	c.Fill(tail, colPaper)
	// accent bar on the left
	c.Fill(RRect(bx+6, by+14, 4, h-28, 2), st.Accent)

	x, y := bx+bubblePad+4, by+bubblePad
	inner -= 4

	// chip + score
	cw := c.TextW(st.Label, fChip) + 18
	c.Fill(RRect(x, y, cw, 20, 10), st.Accent)
	c.Text(x+9, y+3.5, st.Label, fChip, colWhite)
	for i := 0; i < 4; i++ { // little paw-print severity meter
		col := color.Color(colBorder)
		if i < lvl {
			col = st.Accent
		}
		c.Fill(Ellipse(x+cw+14+float64(i)*13, y+10, 4.5, 4.5), col)
	}
	sc := &Scene{Truncated: truncated}
	if !v.Static { // "Copy", small, at the right of the first row
		label, fill, ink := "Copy", color.Color(colPaper), color.Color(colText)
		if v.Copied {
			label, fill, ink = "Copied", colGreen, colWhite
		}
		const pw, ph = 58.0, 20.0
		px := x + inner - pw
		c.Fill(RRect(px-1, y-1, pw+2, ph+2, ph/2+1), colBorder)
		c.Fill(RRect(px, y, pw, ph, ph/2), fill)
		c.TextC(px+pw/2, y+3.5, label, fChip, ink)
		x0, y0 := c.px(px, y)
		x1, y1 := c.px(px+pw, y+ph)
		sc.Copy = image.Rect(int(x0), int(y0), int(math.Ceil(x1)), int(math.Ceil(y1)))
		if truncated {
			hint := "rest the mouse here to read it all"
			fHint := Font{Size: 9}
			if hx := px - 8 - c.TextW(hint, fHint); hx > x+cw+14+4*13 {
				c.Text(hx, y+5, hint, fHint, colMuted)
			}
		}
	}
	{
		x0, y0 := c.px(bx, by)
		x1, y1 := c.px(bx+bubbleW, by+h)
		sc.Bubble = image.Rect(int(x0), int(y0), int(x1), int(y1))
	}
	y += 28

	for _, l := range title {
		c.Text(x, y, l, fTitle, colInk)
		y += 21
	}
	y += 6
	for _, l := range explain {
		c.Text(x, y, l, fBody, colText)
		y += 17.5
	}
	y += 8
	if len(evidence) > 0 {
		c.Text(x, y, "WHAT I SAW", Font{Size: 9, Bold: true}, colMuted)
		y += 14
		bh := float64(len(evidence))*14 + 12
		c.Fill(RRect(x, y, inner, bh, 7), colCode)
		for i, l := range evidence {
			c.Text(x+8, y+6+float64(i)*14, l, fCode, colInk)
		}
		y += bh + 2 + 8
	}
	if len(also) > 0 {
		for _, l := range also {
			c.Text(x, y, l, fSmall, colMuted)
			y += 15
		}
		y += 6
	}
	if len(advice) > 0 {
		c.Text(x, y, "What to do", fBold, st.Accent)
		y += 18
		for _, l := range advice {
			c.Text(x, y, l, fBody, colText)
			y += 17.5
		}
		y += 8
	}
	if a.Fix != nil {
		c.Rect(x, y, inner, 1, colBorder)
		y += 10
		c.Text(x, y, a.Fix.Question, Font{Size: 13.5, Bold: true}, colInk)
		y += 22
		bw := (inner - 10) / 2
		sc.Yes = button(c, x, y, bw, 30, "Yes", st.Accent, colWhite, nil)
		sc.No = button(c, x+bw+10, y, bw, 30, "No", colPaper, colInk, colOutline)
		y += 30 + 10
	}
	if a.Allow != nil {
		if a.Fix == nil {
			c.Rect(x, y, inner, 1, colBorder)
			y += 10
		} else {
			y -= 2
		}
		sc.Allow = button(c, x, y, inner, 26, "Always allow", colPaper, colText, colBorder)
		y += 26 + 6
		for _, l := range allow {
			c.Text(x, y, l, fSmall, colMuted)
			y += 14
		}
		y += 6
	}
	foot := "Click the cat to send him back on patrol"
	if a.Fix != nil {
		foot = "Yes or No: the choice is yours"
		if a.Paused {
			foot = "Yes stops it for good  -  No lets it continue"
		}
	} else if a.Allow != nil {
		foot = "Click the cat to send him back"
	}
	c.Text(x, y, foot, fSmall, colMuted)
	right := a.Mitre
	if more > 0 {
		right = "+" + itoa(more) + " more waiting"
	}
	if right != "" {
		c.Text(x+inner-c.TextW(right, fSmall), y, right, fSmall, colMuted)
	}

	DrawCat(c, catX, catY, catScale, lvl, frame)
	x0, y0 := c.px(catX+8, catY+8)
	x1, y1 := c.px(catX+catW-4, catY+catH)
	sc.Cat = image.Rect(int(x0), int(y0), int(x1), int(y1))
	sc.Img = c.Img
	return sc
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
