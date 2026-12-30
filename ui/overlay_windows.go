//go:build windows

package ui

import (
	"image"
	"math"
	"time"
	"unsafe"

	"pawlice/rules"
)

// Overlay is the cat on the screen: a borderless, always-on-top, transparent
// window in the bottom-right corner. It never takes keyboard focus.
type Overlay struct {
	hwnd     uintptr
	layers   [2]*layer
	scene    *Scene
	x, y     int
	w, h     int
	t0       time.Time
	level    int
	visible  bool
	frame    int
	settled  bool
	alert    *rules.Alert
	more     int
	view     AlertView // complete text while the mouse rests on the bubble
	copied   time.Time // when "Copy" was last used
	OnChoice func(choice int)
}

// NewOverlay creates the (hidden) cat window.
func NewOverlay() *Overlay {
	o := &Overlay{}
	o.hwnd = createWindow(wsExLayered|wsExTopmost|wsExToolWin|wsExNoActiv, wsPopup, "Pawlice cat", 0, 0, 10, 10)
	handlers[o.hwnd] = o.handle
	return o
}

// Visible reports whether the cat is currently on screen.
func (o *Overlay) Visible() bool { return o.visible }

// Show makes the cat appear with an alert.
func (o *Overlay) Show(a *rules.Alert, more int) {
	o.alert, o.more, o.view, o.copied = a, more, AlertView{}, time.Time{}
	o.level = a.Level
	if !o.draw() {
		return
	}
	margin := int(14 * uiScale)
	o.t0 = time.Now()
	o.frame, o.settled, o.visible = 0, false, true
	o.place(0, o.h+margin+20)
	call(pShowWindow, o.hwnd, swShowNoActivate)
	call(pSetWindowPos, o.hwnd, ^uintptr(0), 0, 0, 0, 0, 0x0001|0x0002|0x0010) // topmost, no move/size/activate
	call(pSetTimer, o.hwnd, 1, 15, 0)
	call(pSetTimer, o.hwnd, 2, 120, 0) // where is the mouse?
}

// draw renders the current alert in the current view and works out where
// the window goes: bottom-right corner, growing upwards.
func (o *Overlay) draw() bool {
	o.release()
	s0 := RenderAlertView(o.alert, o.more, uiScale, 0, o.view)
	o.scene = s0
	o.layers[0] = newLayer(s0.Img)
	if o.alert.Level >= 4 {
		o.layers[1] = newLayer(RenderAlertView(o.alert, o.more, uiScale, 1, o.view).Img)
	}
	if o.layers[0] == nil {
		return false
	}
	o.w, o.h = o.layers[0].w, o.layers[0].h
	wa := workArea()
	margin := int(14 * uiScale)
	o.x = int(wa.R) - o.w - margin
	o.y = int(wa.B) - o.h - margin
	if o.y < int(wa.T) {
		o.y = int(wa.T)
	}
	return true
}

// hover shows every text in full while the mouse rests on the bubble, and
// goes back to the short view when it leaves.
func (o *Overlay) hover() {
	if !o.visible || o.scene == nil || o.alert == nil || time.Since(o.t0) < 600*time.Millisecond {
		return
	}
	x, y := cursorIn(o.hwnd)
	p := image.Pt(x, y)
	over := p.In(o.scene.Bubble)
	if o.view.Full { // once open, the whole window counts: no flicker at the edges
		over = p.In(image.Rect(0, 0, o.w, o.h))
	}
	want := o.view
	want.Full = over && (o.view.Full || o.scene.Truncated)
	want.Copied = !o.copied.IsZero() && time.Since(o.copied) < 1500*time.Millisecond
	if want == o.view {
		return
	}
	o.view = want
	if o.draw() {
		o.place(0, 0)
	}
}

// Hide sends the cat away.
func (o *Overlay) Hide() {
	call(pKillTimer, o.hwnd, 1)
	call(pKillTimer, o.hwnd, 2)
	call(pShowWindow, o.hwnd, swHide)
	o.visible = false
	o.release()
}

func (o *Overlay) release() {
	for i := range o.layers {
		o.layers[i].free()
		o.layers[i] = nil
	}
}

func (o *Overlay) place(dx, dy int) {
	l := o.layers[o.frame]
	if l == nil {
		l = o.layers[0]
	}
	if l == nil {
		return
	}
	dst := point{int32(o.x + dx), int32(o.y + dy)}
	size := point{int32(o.w), int32(o.h)}
	var src point
	blend := [4]byte{0, 0, 255, 1} // AC_SRC_OVER, 0, alpha 255, AC_SRC_ALPHA
	call(pUpdateLayeredWindow, o.hwnd, 0, uintptr(unsafe.Pointer(&dst)), uintptr(unsafe.Pointer(&size)),
		l.dc, uintptr(unsafe.Pointer(&src)), 0, uintptr(unsafe.Pointer(&blend)), 2)
}

func (o *Overlay) tick() {
	el := time.Since(o.t0).Seconds()
	dx, dy := 0, 0
	const in = 0.42
	if el < in { // slide in from below, with a little overshoot
		t := el / in
		e := 1 - math.Pow(1-t, 3)
		over := math.Sin(t*math.Pi) * 0.06
		dy = int((1 - e - over) * float64(o.h+40))
	}
	shaking := o.level >= 4 && el < 1.8
	if shaking && el >= in {
		dx = int(math.Sin(el*55) * 6 * uiScale * (1 - el/1.8))
	}
	if o.level >= 4 && o.layers[1] != nil {
		o.frame = int(el/0.4) % 2
	}
	o.place(dx, dy)
	if el >= in && !shaking && !o.settled {
		o.settled = true
		call(pKillTimer, o.hwnd, 1)
		if o.level >= 4 {
			call(pSetTimer, o.hwnd, 1, 400, 0) // keep the siren flashing
		}
	}
}

func (o *Overlay) hit(x, y int) int {
	p := image.Pt(x, y)
	if o.scene == nil {
		return -1
	}
	switch {
	case !o.scene.Yes.Empty() && p.In(o.scene.Yes):
		return ChoiceYes
	case !o.scene.No.Empty() && p.In(o.scene.No):
		return ChoiceNo
	case !o.scene.Allow.Empty() && p.In(o.scene.Allow):
		return ChoiceAllow
	case !o.scene.Copy.Empty() && p.In(o.scene.Copy):
		return choiceCopy
	case p.In(o.scene.Cat):
		return ChoiceDismiss
	}
	return -1
}

func (o *Overlay) handle(hwnd uintptr, m uint32, wp, lp uintptr) (uintptr, bool) {
	switch m {
	case wmTimer:
		if wp == 2 {
			o.hover()
		} else {
			o.tick()
		}
		return 0, true
	case wmMouseActivate:
		return 3, true // MA_NOACTIVATE
	case wmSetCursor:
		x, y := cursorIn(hwnd)
		if o.hit(x, y) >= 0 {
			call(pSetCursor, curHand)
		} else {
			call(pSetCursor, curArrow)
		}
		return 1, true
	case wmLButtonUp:
		x, y := lpXY(lp)
		c := o.hit(x, y)
		if c == choiceCopy { // the cat stays
			if o.alert != nil && setClipboardText(o.hwnd, CopyText(o.alert)) {
				o.copied = time.Now()
				o.view.Copied = true
				if o.draw() {
					o.place(0, 0)
				}
			}
			return 0, true
		}
		if c >= 0 {
			o.Hide()
			if o.OnChoice != nil {
				o.OnChoice(c)
			}
		}
		return 0, true
	}
	return 0, false
}
