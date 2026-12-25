//go:build windows

package ui

import (
	"image"
	"image/color"
	"math"
	"unsafe"
)

// Win is a normal window whose whole content is drawn by a Go function each
// time something changes ("immediate mode"): buttons and checkboxes are just
// shapes plus a clickable rectangle.
type Win struct {
	hwnd     uintptr
	W, H     float64
	Draw     func(c *Canvas, w *Win)
	OnClose  func()
	OnEnter  func()
	OnTimer  func()
	Scroll   float64
	MaxScr   float64
	hots     []hot
	mx, my   int
	hoverIdx int
	pw, ph   int
	buf      []byte
}

type hot struct {
	r  image.Rectangle
	fn func()
}

// NewWin creates a fixed-size window of w x h units, centred on the screen.
func NewWin(title string, w, h float64) *Win {
	win := &Win{W: w, H: h, hoverIdx: -1, mx: -1, my: -1}
	win.pw, win.ph = int(math.Ceil(w*uiScale)), int(math.Ceil(h*uiScale))
	style := uint32(wsCaption | wsSysMenu | wsMinimizeBox)
	r := rect{0, 0, int32(win.pw), int32(win.ph)}
	call(pAdjustWindowRectEx, uintptr(unsafe.Pointer(&r)), uintptr(style), 0, 0)
	ww, wh := int(r.R-r.L), int(r.B-r.T)
	wa := workArea()
	x := int(wa.L) + (int(wa.R-wa.L)-ww)/2
	y := int(wa.T) + (int(wa.B-wa.T)-wh)/2
	if y < int(wa.T) {
		y = int(wa.T)
	}
	win.hwnd = createWindow(0, style, title, x, y, ww, wh)
	handlers[win.hwnd] = win.handle
	call(pSendMessage, win.hwnd, wmSetIcon, 1, catIcon(int(32*uiScale)))
	call(pSendMessage, win.hwnd, wmSetIcon, 0, catIcon(int(16*uiScale)))
	return win
}

// Show displays the window and brings it to the front.
func (w *Win) Show() {
	call(pShowWindow, w.hwnd, swShow)
	call(pSetForegroundWindow, w.hwnd)
}

// Close destroys the window.
func (w *Win) Close() { call(pDestroyWindow, w.hwnd) }

// Invalidate asks for a redraw.
func (w *Win) Invalidate() { call(pInvalidateRect, w.hwnd, 0, 0) }

// Hot makes a rectangle clickable for this frame and tells whether the mouse
// is over it.
func (w *Win) Hot(c *Canvas, x, y, wd, ht float64, fn func()) bool {
	x0, y0 := c.px(x, y)
	x1, y1 := c.px(x+wd, y+ht)
	r := image.Rect(int(x0), int(y0), int(x1), int(y1))
	w.hots = append(w.hots, hot{r, fn})
	return image.Pt(w.mx, w.my).In(r)
}

// Button draws a pill button.
func (w *Win) Button(c *Canvas, x, y, wd, ht float64, label string, primary bool, fn func()) {
	over := w.Hot(c, x, y, wd, ht, fn)
	fill, ink := color.Color(colPaper), color.Color(colInk)
	var border color.Color = colOutline
	if primary {
		fill, ink, border = rgb(0x3A86FF), colWhite, nil
		if over {
			fill = rgb(0x2468D8)
		}
	} else if over {
		fill = rgb(0xF1EEE6)
	}
	c.Fill(RRect(x, y+2, wd, ht, ht/2), rgba(0x000000, 28))
	if border != nil {
		c.Fill(RRect(x-1.5, y-1.5, wd+3, ht+3, ht/2+1.5), border)
	}
	c.Fill(RRect(x, y, wd, ht, ht/2), fill)
	c.TextC(x+wd/2, y+(ht-18)/2, label, Font{Size: 13.5, Bold: true}, ink)
}

// Check draws a checkbox with a label and an optional second line.
func (w *Win) Check(c *Canvas, x, y, wd float64, label, sub string, v *bool, enabled bool) {
	fn := func() { *v = !*v }
	if !enabled {
		fn = nil
	}
	over := w.Hot(c, x, y, wd, 30, fn) && enabled
	box := RRect(x, y+4, 18, 18, 5)
	switch {
	case !enabled:
		c.Fill(box, rgb(0xDDD8CC))
	case *v:
		c.Fill(box, rgb(0x3A86FF))
	default:
		c.Fill(RRect(x-1.5, y+2.5, 21, 21, 6), colOutline)
		c.Fill(box, colWhite)
	}
	if *v || !enabled {
		c.Stroke(Line(x+4.5, y+13.5, x+8, y+17, x+14, y+9.5), 2.4, colWhite)
	}
	ink := colInk
	if !enabled {
		ink = colMuted
	}
	if over {
		ink = rgb(0x2468D8)
	}
	c.Text(x+28, y+1, label, Font{Size: 13, Bold: true}, ink)
	if sub != "" {
		c.Text(x+28, y+17, sub, Font{Size: 10.5}, colMuted)
	}
}

// Link draws clickable text.
func (w *Win) Link(c *Canvas, x, y float64, label string, fn func()) {
	f := Font{Size: 12.5}
	tw := c.TextW(label, f)
	over := w.Hot(c, x-4, y-3, tw+8, 22, fn)
	col := rgb(0x3A86FF)
	if over {
		col = rgb(0x1D4FB0)
	}
	c.Text(x, y, label, f, col)
	c.Rect(x, y+17, tw, 1, col)
}

func (w *Win) render() {
	c := NewCanvas(w.W, w.H, uiScale)
	c.Clear(rgb(0xF6F3EA))
	w.hots = w.hots[:0]
	if w.Draw != nil {
		w.Draw(c, w)
	}
	w.buf = c.BGRA()
	w.pw, w.ph = c.Img.Bounds().Dx(), c.Img.Bounds().Dy()
}

func (w *Win) hotAt(x, y int) int {
	for i := len(w.hots) - 1; i >= 0; i-- {
		if w.hots[i].fn != nil && image.Pt(x, y).In(w.hots[i].r) {
			return i
		}
	}
	return -1
}

func (w *Win) handle(hwnd uintptr, m uint32, wp, lp uintptr) (uintptr, bool) {
	switch m {
	case wmEraseBkgnd:
		return 1, true
	case wmPaint:
		w.render()
		var ps [72]byte
		dc := call(pBeginPaint, hwnd, uintptr(unsafe.Pointer(&ps[0])))
		bi := bitmapInfoHeader{Width: int32(w.pw), Height: -int32(w.ph), Planes: 1, BitCount: 32}
		bi.Size = uint32(unsafe.Sizeof(bi))
		if len(w.buf) > 0 {
			call(pSetDIBitsToDevice, dc, 0, 0, uintptr(w.pw), uintptr(w.ph), 0, 0, 0, uintptr(w.ph),
				uintptr(unsafe.Pointer(&w.buf[0])), uintptr(unsafe.Pointer(&bi)), 0)
		}
		call(pEndPaint, hwnd, uintptr(unsafe.Pointer(&ps[0])))
		return 0, true
	case wmMouseMove:
		w.mx, w.my = lpXY(lp)
		if i := w.hotAt(w.mx, w.my); i != w.hoverIdx {
			w.hoverIdx = i
			w.Invalidate()
		}
		return 0, true
	case wmSetCursor:
		if lp&0xFFFF == 1 { // client area
			if w.hoverIdx >= 0 {
				call(pSetCursor, curHand)
			} else {
				call(pSetCursor, curArrow)
			}
			return 1, true
		}
	case wmLButtonUp:
		x, y := lpXY(lp)
		if i := w.hotAt(x, y); i >= 0 {
			w.hots[i].fn()
			w.Invalidate()
		}
		return 0, true
	case wmMouseWheel:
		d := float64(int16(wp>>16)) / 120
		w.Scroll = math.Max(0, math.Min(w.MaxScr, w.Scroll-d*60))
		w.Invalidate()
		return 0, true
	case wmKeyDown:
		switch wp {
		case 0x0D:
			if w.OnEnter != nil {
				w.OnEnter()
				w.Invalidate()
			}
		case 0x1B:
			call(pPostMessage, hwnd, wmClose, 0, 0)
		case 0x26, 0x21:
			w.Scroll = math.Max(0, w.Scroll-80)
			w.Invalidate()
		case 0x28, 0x22:
			w.Scroll = math.Min(w.MaxScr, w.Scroll+80)
			w.Invalidate()
		}
		return 0, true
	case wmTimer:
		if w.OnTimer != nil {
			w.OnTimer()
		}
		return 0, true
	case wmDestroy:
		delete(handlers, hwnd)
		if w.OnClose != nil {
			w.OnClose()
		}
		return 0, true
	}
	return 0, false
}
