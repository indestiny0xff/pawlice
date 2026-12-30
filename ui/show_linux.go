//go:build linux

package ui

import (
	"fmt"
	"image"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"

	"pawlice/core"
	"pawlice/rules"
)

// On Linux the cat is a small borderless window drawn by Pawlice itself and
// placed in the bottom-right corner (X11, which also covers Wayland desktops
// through XWayland). If no such display is reachable it falls back to a
// standard dialog (zenity / kdialog), then to a desktop notification.

func showAlert(al *rules.Alert, more int) int {
	if c, ok := showX11(al, more); ok {
		return c
	}
	yesNo := func(ok bool) int {
		if ok {
			return ChoiceYes
		}
		return ChoiceNo
	}
	title := core.Name + " - " + core.CatName
	text := al.Title + "\n\n" + AlertText(al)
	icon := catPNG(al.Level)
	if p, err := exec.LookPath("zenity"); err == nil {
		args := []string{"--title", title, "--width", "460", "--window-icon", icon, "--text", text, "--no-markup"}
		if al.Allow != nil { // an extra button: zenity prints its label when it is the one clicked
			args = append(args, "--extra-button", "Always allow")
		}
		kind := []string{"--info"}
		if al.Fix != nil {
			kind = []string{"--question", "--ok-label", "Yes", "--cancel-label", "No"}
		}
		out, err := exec.Command(p, append(kind, args...)...).Output()
		switch {
		case strings.Contains(string(out), "Always allow"):
			return ChoiceAllow
		case al.Fix != nil:
			return yesNo(err == nil)
		}
		return ChoiceDismiss
	}
	if p, err := exec.LookPath("kdialog"); err == nil {
		code := func(args ...string) int {
			err := exec.Command(p, append([]string{"--title", title, "--icon", icon}, args...)...).Run()
			if ee, ok := err.(*exec.ExitError); ok {
				return ee.ExitCode()
			}
			if err != nil {
				return 1
			}
			return 0
		}
		switch {
		case al.Fix != nil && al.Allow != nil: // 0 = Yes, 1 = No, 2 = the third button
			switch code("--yesnocancel", text, "--cancel-label", "Always allow") {
			case 0:
				return ChoiceYes
			case 2:
				return ChoiceAllow
			}
			return ChoiceNo
		case al.Fix != nil:
			return yesNo(code("--yesno", text) == 0)
		case al.Allow != nil:
			if code("--yesno", text, "--yes-label", "OK", "--no-label", "Always allow") == 1 {
				return ChoiceAllow
			}
			return ChoiceDismiss
		}
		code("--msgbox", text)
		return ChoiceDismiss
	}
	if p, err := exec.LookPath("notify-send"); err == nil {
		_ = exec.Command(p, "-u", "critical", "-i", icon, title+": "+al.Title, AlertText(al)).Run()
		time.Sleep(4 * time.Second)
		return ChoiceDismiss
	}
	fmt.Fprintf(os.Stderr, "\n[%s] %s\n%s\n", core.CatName, al.Title, AlertText(al))
	time.Sleep(4 * time.Second)
	return ChoiceDismiss
}

func hit(r image.Rectangle, x, y int) bool { return !r.Empty() && image.Pt(x, y).In(r) }

// showX11 draws the cat and waits for a click. ok is false when no X display
// could be used.
func showX11(al *rules.Alert, more int) (choice int, ok bool) {
	conn, err := xgb.NewConn()
	if err != nil {
		return ChoiceDismiss, false
	}
	defer conn.Close()
	setup := xproto.Setup(conn)
	screen := setup.DefaultScreen(conn)
	sw, sh := int(screen.WidthInPixels), int(screen.HeightInPixels)

	scale := 1.0
	if sh >= 1700 && sh < 8000 {
		scale = 1.5
	}
	sc := RenderAlertView(al, more, scale, 0, AlertView{Static: true})
	w, h := sc.Img.Bounds().Dx(), sc.Img.Bounds().Dy()

	// A 32-bit visual gives real transparency around the cat when the desktop
	// has a compositor (all modern ones do). Without one, use a plain window.
	var visual xproto.Visualid
	depth := byte(0)
	for _, d := range screen.AllowedDepths {
		if d.Depth != 32 {
			continue
		}
		for _, v := range d.Visuals {
			if v.Class == xproto.VisualClassTrueColor {
				visual, depth = v.VisualId, 32
				break
			}
		}
	}
	pix := make([]byte, w*h*4)
	src := sc.Img.Pix
	if depth == 32 {
		for i := 0; i+3 < len(src); i += 4 { // RGBA (already premultiplied) -> BGRA
			pix[i], pix[i+1], pix[i+2], pix[i+3] = src[i+2], src[i+1], src[i], src[i+3]
		}
	} else {
		visual, depth = screen.RootVisual, screen.RootDepth
		const br, bg, bb = 0xF3, 0xEF, 0xE6 // paper colour behind the cat
		for i := 0; i+3 < len(src); i += 4 {
			a := uint32(src[i+3])
			pix[i] = byte(uint32(src[i+2]) + bb*(255-a)/255)
			pix[i+1] = byte(uint32(src[i+1]) + bg*(255-a)/255)
			pix[i+2] = byte(uint32(src[i]) + br*(255-a)/255)
			pix[i+3] = 0xFF
		}
	}
	x, y := sw-w-24, sh-h-64
	if sw > 16000 || sh < 300 || x < 0 || y < 0 { // odd virtual screens (remote sessions)
		x, y = 80, 80
	}
	cmap, _ := xproto.NewColormapId(conn)
	if xproto.CreateColormapChecked(conn, xproto.ColormapAllocNone, cmap, screen.Root, visual).Check() != nil {
		return ChoiceDismiss, false
	}
	win, _ := xproto.NewWindowId(conn)
	err = xproto.CreateWindowChecked(conn, depth, win, screen.Root, int16(x), int16(y), uint16(w), uint16(h), 0,
		xproto.WindowClassInputOutput, visual,
		xproto.CwBackPixel|xproto.CwBorderPixel|xproto.CwOverrideRedirect|xproto.CwEventMask|xproto.CwColormap,
		[]uint32{0, 0, 1, xproto.EventMaskExposure | xproto.EventMaskButtonPress, uint32(cmap)}).Check()
	if err != nil {
		return ChoiceDismiss, false
	}
	name := core.Name
	xproto.ChangeProperty(conn, xproto.PropModeReplace, win, xproto.AtomWmName, xproto.AtomString, 8, uint32(len(name)), []byte(name))
	gc, _ := xproto.NewGcontextId(conn)
	xproto.CreateGC(conn, gc, xproto.Drawable(win), 0, nil)
	paint := func() {
		rows := (int(setup.MaximumRequestLength)*4 - 64) / (w * 4)
		if rows < 1 {
			rows = 1
		}
		for top := 0; top < h; top += rows {
			n := rows
			if top+n > h {
				n = h - top
			}
			xproto.PutImage(conn, xproto.ImageFormatZPixmap, xproto.Drawable(win), gc, uint16(w), uint16(n), 0, int16(top), 0, depth, pix[top*w*4:(top+n)*w*4])
		}
	}
	if xproto.MapWindowChecked(conn, win).Check() != nil {
		return ChoiceDismiss, false
	}
	paint()

	// Stay on top of whatever opens later, until answered.
	var once sync.Once
	done := make(chan struct{})
	finish := func() { once.Do(func() { close(done) }) }
	defer finish()
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				xproto.ConfigureWindow(conn, win, xproto.ConfigWindowStackMode, []uint32{xproto.StackModeAbove})
			}
		}
	}()
	for {
		ev, err := conn.WaitForEvent()
		if ev == nil && err == nil {
			return ChoiceDismiss, true // display closed (session ending)
		}
		switch e := ev.(type) {
		case xproto.ExposeEvent:
			if e.Count == 0 {
				paint()
			}
		case xproto.ButtonPressEvent:
			px, py := int(e.EventX), int(e.EventY)
			switch {
			case hit(sc.Yes, px, py):
				return ChoiceYes, true
			case hit(sc.Allow, px, py):
				return ChoiceAllow, true
			case hit(sc.No, px, py):
				return ChoiceNo, true
			case hit(sc.Cat, px, py):
				return ChoiceDismiss, true
			}
		}
	}
}

// --- clipboard (read with the common command-line helpers when present) ---

func clipTool() (read, clear []string) {
	wayland := os.Getenv("WAYLAND_DISPLAY") != ""
	gnome := strings.Contains(strings.ToLower(os.Getenv("XDG_CURRENT_DESKTOP")), "gnome")
	if _, err := exec.LookPath("xclip"); err == nil && os.Getenv("DISPLAY") != "" {
		return []string{"xclip", "-o", "-selection", "clipboard"}, []string{"xclip", "-selection", "clipboard", "-i", "/dev/null"}
	}
	if _, err := exec.LookPath("xsel"); err == nil && os.Getenv("DISPLAY") != "" {
		return []string{"xsel", "--clipboard", "--output"}, []string{"xsel", "--clipboard", "--clear"}
	}
	// wl-paste makes the focus flicker on GNOME each time it runs: skip it there.
	if _, err := exec.LookPath("wl-paste"); err == nil && wayland && !gnome {
		return []string{"wl-paste", "--no-newline"}, []string{"wl-copy", "--clear"}
	}
	return nil, nil
}

func readClipboard() string {
	read, _ := clipTool()
	if read == nil {
		return ""
	}
	out, err := exec.Command(read[0], read[1:]...).Output()
	if err != nil || len(out) > 20000 {
		return ""
	}
	return string(out)
}

func clearClipboard() {
	if _, clear := clipTool(); clear != nil {
		_ = exec.Command(clear[0], clear[1:]...).Run()
	}
}
