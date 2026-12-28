//go:build windows

package ui

import (
	"image/png"
	"os"
	"path/filepath"

	"pawlice/core"
	"pawlice/setup"
)

// RenderPages draws the setup window's pages to PNG files, so that their
// layout can be checked without opening the window.
func RenderPages(dir string, scale float64) error {
	_ = os.MkdirAll(dir, 0o755)
	Init()
	s := &setupUI{cfg: core.DefaultConfig(), sysmon: setup.SysmonInstalled()}
	w := &Win{W: 720, H: 600, hoverIdx: -1, mx: -1, my: -1}
	s.win = w
	for _, page := range []string{"welcome", "custom", "manage", "confirm"} {
		s.page = page
		c := NewCanvas(w.W, w.H, scale)
		c.Clear(rgb(0xF6F3EA))
		w.hots = w.hots[:0]
		s.draw(c, w)
		f, err := os.Create(filepath.Join(dir, "page-"+page+".png"))
		if err != nil {
			return err
		}
		_ = png.Encode(f, c.Img)
		f.Close()
	}
	return nil
}
