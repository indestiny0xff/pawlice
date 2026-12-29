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
	// pages that list steps, with the longest notes they can carry
	shot := func(page string, steps []setup.Step) error {
		s.page, s.steps = page, steps
		c := NewCanvas(w.W, w.H, scale)
		c.Clear(rgb(0xF6F3EA))
		w.hots = w.hots[:0]
		s.draw(c, w)
		f, err := os.Create(filepath.Join(dir, "page-"+page+".png"))
		if err != nil {
			return err
		}
		_ = png.Encode(f, c.Img)
		return f.Close()
	}
	if err := shot("removed", []setup.Step{
		{Label: "Stopping the patrol", State: setup.OK},
		{Label: "Putting Windows' logging settings back", State: setup.OK, Note: "3 setting(s) restored"},
		{Label: "Removing Sysmon (only if I installed it)", State: setup.Skipped, Note: "it was there before me: I left it running, with the settings I gave it"},
		{Label: "Cleaning up files", State: setup.Warn, Note: "your locked-away files are kept in the quarantine folder"},
	}); err != nil {
		return err
	}
	if err := shot("removing", []setup.Step{
		{Label: "Stopping the patrol", State: setup.OK},
		{Label: "Putting Windows' logging settings back", State: setup.Running},
		{Label: "Removing Sysmon (only if I installed it)"},
		{Label: "Cleaning up files"},
	}); err != nil {
		return err
	}
	return shot("done", []setup.Step{
		{Label: "Putting " + core.CatName + " in his office", State: setup.OK, Note: core.InstallDir()},
		{Label: "Asking Windows to note which programs start", State: setup.OK},
		{Label: "Asking Windows to note PowerShell scripts", State: setup.OK},
		{Label: "Sysmon, the extra pair of eyes", State: setup.Warn, Note: "already installed; I could not give it my settings (Sysmon said: error). Some rules will see less."},
		{Label: "Starting the background patrol", State: setup.OK},
		{Label: "Making the cat come back at every login", State: setup.OK},
	})
}
