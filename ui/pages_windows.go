//go:build windows

package ui

import (
	"image/color"
	"sort"
	"strings"
	"time"

	"pawlice/core"
	"pawlice/rules"
	"pawlice/setup"
)

// ---------------------------------------------------------- config <-> text

func cfgBits(c *core.Config) []*bool {
	return []*bool{&c.RunBox, &c.Startup, &c.Settings, &c.SecurityLog, &c.PowerShell, &c.Defender, &c.Sysmon,
		&c.Clipboard, &c.Downloads, &c.ProcAudit, &c.ScriptBlock, &c.InstallSysmon, &c.SysmonUpdate, &c.Pause, &c.MemScan, &c.FileAudit}
}

func encodeCfg(c core.Config) string {
	var sb strings.Builder
	for _, b := range cfgBits(&c) {
		if *b {
			sb.WriteByte('1')
		} else {
			sb.WriteByte('0')
		}
	}
	sb.WriteByte(rules.NormMode(c.Mode)[0]) // b, i or e
	return sb.String()
}

func decodeCfg(s string) core.Config {
	c := core.DefaultConfig()
	bits := cfgBits(&c)
	if len(s) != len(bits)+1 {
		return c
	}
	for i, b := range bits {
		*b = s[i] == '1'
	}
	for _, m := range rules.Modes {
		if m[0] == s[len(bits)] {
			c.Mode = m
		}
	}
	return c
}

// ------------------------------------------------------------------- setup

type setupUI struct {
	win     *Win
	page    string
	cfg     core.Config
	steps   []setup.Step
	err     error
	sysmon  bool
	working bool
}

// RunSetup shows the setup wizard. mode is "" (welcome or manage),
// "do-install" / "do-uninstall" (already elevated, start right away) or
// "uninstall" (ask first).
func RunSetup(mode, arg string) {
	Init()
	s := &setupUI{cfg: core.DefaultConfig(), sysmon: setup.SysmonInstalled()}
	s.win = NewWin(core.Name+" setup", 720, 600)
	s.win.Draw = s.draw
	s.win.OnClose = Quit
	switch mode {
	case "do-install":
		s.cfg = decodeCfg(arg)
		s.startInstall()
	case "do-uninstall":
		s.startUninstall()
	case "uninstall":
		s.page = "confirm"
	default:
		if core.IsInstalled() {
			s.cfg = core.LoadConfig()
			s.page = "manage"
		} else {
			s.page = "welcome"
		}
		if arg != "" {
			s.page = arg // jump straight to a page (used when testing the look)
		}
	}
	s.win.OnEnter = func() {
		switch s.page {
		case "welcome":
			s.install()
		case "done", "removed":
			s.win.Close()
		}
	}
	s.win.Show()
	Loop()
}

func (s *setupUI) install() {
	if setup.IsElevated() {
		s.startInstall()
		return
	}
	if err := setup.Elevate("do-install " + encodeCfg(s.cfg)); err == nil {
		s.win.Close()
	}
}

func (s *setupUI) uninstall() {
	if setup.IsElevated() {
		s.startUninstall()
		return
	}
	if err := setup.Elevate("do-uninstall"); err == nil {
		s.win.Close()
	}
}

func (s *setupUI) progress(steps []setup.Step) {
	Post(func() {
		s.steps = steps
		s.win.Invalidate()
	})
}

func (s *setupUI) startInstall() {
	s.page, s.working = "working", true
	go func() {
		err := setup.Install(s.cfg, s.progress)
		Post(func() {
			s.err, s.working, s.page = err, false, "done"
			s.win.Invalidate()
		})
	}()
}

func (s *setupUI) startUninstall() {
	s.page, s.working = "removing", true
	go func() {
		err := setup.Uninstall(s.progress)
		Post(func() {
			s.err, s.working, s.page = err, false, "removed"
			s.win.Invalidate()
		})
	}()
}

func (s *setupUI) draw(c *Canvas, w *Win) {
	// soft decorative background
	c.Fill(Ellipse(110, 640, 380, 300), rgb(0xECE7DA))
	switch s.page {
	case "welcome":
		s.welcome(c, w)
	case "custom":
		s.custom(c, w)
	case "working", "removing":
		s.progressPage(c, w)
	case "done":
		s.done(c, w)
	case "manage":
		s.manage(c, w)
	case "confirm":
		s.confirm(c, w)
	case "removed":
		DrawCat(c, 290, 14, 0.7, 1, 0)
		c.TextC(360, 212, core.CatName+" went home", Font{Size: 24, Bold: true}, colInk)
		c.TextC(360, 252, core.Name+" was removed and Windows' settings were put back.", Font{Size: 13.5}, colText)
		s.stepList(c, 170, 300)
		w.Button(c, 285, 540, 150, 42, "Close", true, w.Close)
	}
}

func bullet(c *Canvas, x, y, w float64, text string) float64 {
	c.Fill(Ellipse(x+5, y+10, 4, 4), rgb(0x3A86FF))
	return c.Para(x+20, y, w-20, text, Font{Size: 13.5}, colText, 19.5, 3) + 10
}

func (s *setupUI) welcome(c *Canvas, w *Win) {
	DrawCat(c, 28, 170, 1.25, 1, 0)
	x := 300.0
	c.Text(x, 84, "Meet "+core.CatName, Font{Size: 28, Bold: true}, colInk)
	y := 132.0
	y += c.Para(x, y, 380, "Your antivirus catches known viruses. "+core.Name+" adds a second guard: a police cat who notices when something on your PC behaves strangely, and tells you in plain words.", Font{Size: 14}, colText, 21, 5) + 18
	y += bullet(c, x, y, 380, "He reads the journals Windows already keeps. Nothing ever leaves your PC.")
	y += bullet(c, x, y, 380, "When something looks fishy he pops up. The angrier he looks, the more serious it is.")
	y += bullet(c, x, y, 380, "He stops a threat only if you answer Yes. The most dangerous ones are paused until you do.")
	y += 14
	w.Button(c, x, y, 232, 46, "Quick install (recommended)", true, s.install)
	w.Button(c, x+246, y, 134, 46, "Customize", false, func() { s.page = "custom" })
	y += 66
	w.Link(c, x, y, "See the cat in action first", func() { spawnSelf("demo") })
	c.Text(x, 556, "Windows will ask for administrator permission once, to read its security journals.", Font{Size: 10.5}, colMuted)
}

func (s *setupUI) custom(c *Canvas, w *Win) {
	c.Text(40, 26, "Choose what the cat watches", Font{Size: 22, Bold: true}, colInk)
	c.Text(40, 58, "Everything is on by default. Untick what you don't want.", Font{Size: 12.5}, colMuted)
	// how much he tells: three levels
	c.Text(404, 14, "HOW MUCH SHOULD HE TELL YOU?", Font{Size: 10, Bold: true}, colMuted)
	names := []string{"Beginner", "Intermediate", "Expert"}
	px := 404.0
	for i, m := range rules.Modes {
		m := m
		wd := []float64{84.0, 104.0, 76.0}[i]
		on := rules.NormMode(s.cfg.Mode) == m
		over := w.Hot(c, px, 30, wd, 26, func() { s.cfg.Mode = m })
		fill, ink := color.Color(colPaper), color.Color(colInk)
		switch {
		case on:
			fill, ink = rgb(0x3A86FF), colWhite
		case over:
			fill = rgb(0xF1EEE6)
		}
		if !on {
			c.Fill(RRect(px-1.5, 28.5, wd+3, 29, 14.5), colOutline)
		}
		c.Fill(RRect(px, 30, wd, 26, 13), fill)
		c.TextC(px+wd/2, 34, names[i], Font{Size: 11.5, Bold: true}, ink)
		px += wd + 8
	}
	c.Text(404, 62, map[string]string{
		rules.ModeBeginner:     "Only the most serious: what he pauses, the furious cat",
		rules.ModeIntermediate: "Serious alerts and up",
		rules.ModeExpert:       "Everything his rules recognise",
	}[rules.NormMode(s.cfg.Mode)], Font{Size: 10.5}, colMuted)
	col1, col2, y0, cw := 40.0, 372.0, 92.0, 310.0
	c.Text(col1, y0, "ON THE LOOKOUT FOR", Font{Size: 10, Bold: true}, colMuted)
	y := y0 + 22
	row := func(x float64, label, sub string, v *bool, enabled bool) {
		w.Check(c, x, y, cw, label, sub, v, enabled)
		y += 43
	}
	row(col1, "Fake \"I'm not a robot\" traps", "Commands pasted in the Run box (ClickFix)", &s.cfg.RunBox, true)
	row(col1, "Programs that start by themselves", "Registry, Startup folder, scheduled tasks", &s.cfg.Startup, true)
	row(col1, "Windows safety settings", "Antivirus, firewall, remote access, UAC...", &s.cfg.Settings, true)
	row(col1, "Windows security journals", "New accounts, services, log wiping...", &s.cfg.SecurityLog, true)
	row(col1, "PowerShell activity", "Dangerous scripts and commands", &s.cfg.PowerShell, true)
	row(col1, "Windows Defender alerts", "Threats found, protection switched off", &s.cfg.Defender, true)
	row(col1, "Sysmon events", "Password theft, injections, odd connections", &s.cfg.Sysmon, true)
	y = y0 + 22
	c.Text(col2, y0, "IN YOUR SESSION", Font{Size: 10, Bold: true}, colMuted)
	row(col2, "Commands copied by websites", "Checks the clipboard for trap commands", &s.cfg.Clipboard, true)
	row(col2, "Risky downloads", "Disguised programs in your Downloads", &s.cfg.Downloads, true)
	y += 12
	c.Text(col2, y, "EXTRA WINDOWS RECORDING", Font{Size: 10, Bold: true}, colMuted)
	y += 22
	row(col2, "Note every program that starts", "Built into Windows, just switched off", &s.cfg.ProcAudit, true)
	row(col2, "Note PowerShell scripts", "Built into Windows, just switched off", &s.cfg.ScriptBlock, true)
	row(col2, "Note who opens saved passwords", "Browser passwords, cookies, crypto wallets", &s.cfg.FileAudit, true)
	if s.sysmon {
		row(col2, "Give Sysmon my settings", "It is already installed; mine replace its own", &s.cfg.SysmonUpdate, true)
	} else {
		row(col2, "Install Sysmon (free, from Microsoft)", "Downloads ~5 MB; you accept its licence", &s.cfg.InstallSysmon, true)
	}
	y = y0 + 22 + 7*43 + 6
	c.Text(col1, y, "WHEN IT IS VERY SERIOUS", Font{Size: 10, Bold: true}, colMuted)
	y += 22
	w.Check(c, col1, y, cw, "Pause the program until I answer", "Very serious alerts: frozen until Yes or No", &s.cfg.Pause, true)
	w.Check(c, col2, y, cw, "Look inside new programs' memory", "Unsigned or from Downloads, Temp, AppData", &s.cfg.MemScan, true)
	c.Rect(40, 500, 640, 1, colBorder)
	c.Text(40, 512, "Removing "+core.Name+" later puts these Windows settings back.", Font{Size: 10.5}, colMuted)
	w.Button(c, 40, 540, 110, 42, "Back", false, func() { s.page = "welcome" })
	w.Button(c, 520, 540, 160, 42, "Install", true, s.install)
}

func stepIcon(c *Canvas, x, y float64, state int) {
	switch state {
	case setup.OK:
		c.Fill(Ellipse(x, y, 10, 10), colGreen)
		c.Stroke(Line(x-4.5, y+0.5, x-1, y+4, x+5, y-3.5), 2.4, colWhite)
	case setup.Running:
		c.Fill(Ellipse(x, y, 10, 10), rgb(0x3A86FF))
		for i := -1.0; i <= 1; i++ {
			c.Fill(Ellipse(x+i*4.5, y, 1.6, 1.6), colWhite)
		}
	case setup.Warn:
		c.Fill(Ellipse(x, y, 10, 10), rgb(0xE09400))
		c.Stroke(Line(x, y-5, x, y+1), 2.4, colWhite)
		c.Fill(Ellipse(x, y+5, 1.5, 1.5), colWhite)
	case setup.Failed:
		c.Fill(Ellipse(x, y, 10, 10), rgb(0xE63946))
		c.Stroke(Line(x-4, y-4, x+4, y+4), 2.4, colWhite)
		c.Stroke(Line(x+4, y-4, x-4, y+4), 2.4, colWhite)
	case setup.Skipped:
		c.Fill(Ellipse(x, y, 10, 10), rgb(0xC9C4B8))
		c.Stroke(Line(x-4, y, x+4, y), 2.4, colWhite)
	default:
		c.Fill(Ellipse(x, y, 10, 10), rgb(0xC9C4B8))
		c.Fill(Ellipse(x, y, 7.5, 7.5), rgb(0xF6F3EA))
	}
}

func (s *setupUI) stepList(c *Canvas, x, y float64) {
	for _, st := range s.steps {
		stepIcon(c, x+10, y+11, st.State)
		c.Text(x+32, y+1, st.Label, Font{Size: 13.5, Bold: true}, colInk)
		if st.Note != "" {
			note := c.Wrap(st.Note, Font{Size: 11}, 380, 1)
			c.Text(x+32, y+20, note[0], Font{Size: 11}, colMuted)
		}
		y += 44
	}
}

func (s *setupUI) progressPage(c *Canvas, w *Win) {
	DrawCat(c, 30, 170, 1.05, 1, 0)
	title := "Getting " + core.CatName + " ready..."
	if s.page == "removing" {
		title = "Packing up..."
	}
	c.Text(270, 60, title, Font{Size: 24, Bold: true}, colInk)
	c.Text(270, 98, "This takes a few seconds.", Font{Size: 13}, colMuted)
	s.stepList(c, 270, 150)
}

func (s *setupUI) done(c *Canvas, w *Win) {
	if s.err != nil {
		DrawCat(c, 30, 170, 1.05, 2, 0)
		c.Text(270, 50, "Hmm, something went wrong", Font{Size: 24, Bold: true}, colInk)
		c.Para(270, 90, 410, s.err.Error(), Font{Size: 12.5}, rgb(0xE63946), 18, 3)
	} else {
		DrawCat(c, 30, 170, 1.05, 1, 0)
		c.Text(270, 50, "All set! The cat is on patrol", Font{Size: 24, Bold: true}, colInk)
		c.Para(270, 90, 410, "He lives next to the clock (the little cat icon). You won't see him unless something looks fishy.", Font{Size: 13}, colText, 19, 3)
	}
	s.stepList(c, 270, 160)
	w.Button(c, 530, 540, 150, 42, "Close", true, w.Close)
}

func (s *setupUI) manage(c *Canvas, w *Win) {
	state := setup.ServiceState(core.ServiceName)
	mood := 1
	if state != "running" {
		mood = 2
	}
	DrawCat(c, 30, 170, 1.05, mood, 0)
	x := 270.0
	c.Text(x, 44, core.CatName+"'s office", Font{Size: 26, Bold: true}, colInk)
	y := 96.0
	line := func(ok bool, label, note string) {
		st := setup.OK
		if !ok {
			st = setup.Skipped
		}
		stepIcon(c, x+10, y+11, st)
		c.Text(x+32, y+2, label, Font{Size: 13.5, Bold: true}, colInk)
		if note != "" {
			c.Text(x+32+c.TextW(label, Font{Size: 13.5, Bold: true})+10, y+4, note, Font{Size: 11.5}, colMuted)
		}
		y += 27
	}
	if state == "running" {
		line(true, "Background patrol", "running")
	} else {
		stepIcon(c, x+10, y+11, setup.Failed)
		c.Text(x+32, y+2, "Background patrol is "+state, Font{Size: 13.5, Bold: true}, rgb(0xE63946))
		y += 27
	}
	line(s.cfg.RunBox, "Fake CAPTCHA traps (Run box)", "")
	line(s.cfg.Startup, "Programs that start by themselves", "")
	line(s.cfg.Settings, "Windows safety settings", "")
	line(s.cfg.SecurityLog, "Windows security journals", "")
	line(s.cfg.PowerShell, "PowerShell activity", "")
	line(s.cfg.Defender, "Windows Defender alerts", "")
	if s.sysmon {
		line(s.cfg.Sysmon, "Sysmon events", "")
	} else {
		line(false, "Sysmon events", "Sysmon is not installed")
	}
	line(s.cfg.Clipboard, "Commands copied by websites", "")
	line(s.cfg.Downloads, "Risky downloads", "")
	line(s.cfg.Pause, "Pause very dangerous programs until I answer", "")
	line(s.cfg.MemScan, "Look inside new programs' memory", "")
	line(true, "Level: "+rules.NormMode(s.cfg.Mode), map[string]string{
		rules.ModeBeginner: "only the most serious alerts", rules.ModeIntermediate: "serious alerts and up", rules.ModeExpert: "every alert",
	}[rules.NormMode(s.cfg.Mode)])
	c.Text(x, y+6, itoa(len(rules.All)+len(rules.Watches))+" detections loaded  -  version "+core.Version, Font{Size: 10.5}, colMuted)

	w.Button(c, x, 484, 196, 40, "Open the notebook", true, func() { spawnSelf("notebook") })
	w.Button(c, x+210, 484, 196, 40, "Test the cat", false, func() { spawnSelf("demo") })
	w.Button(c, x, 536, 196, 40, "Change what he watches", false, func() { s.page = "custom" })
	w.Button(c, x+210, 536, 196, 40, "Uninstall", false, func() { s.page = "confirm" })
}

func (s *setupUI) confirm(c *Canvas, w *Win) {
	DrawCat(c, 260, 60, 1, 2, 0)
	c.TextC(360, 310, "Send "+core.CatName+" home?", Font{Size: 24, Bold: true}, colInk)
	c.TextC(360, 352, "This removes "+core.Name+" and puts back the Windows settings it changed.", Font{Size: 13.5}, colText)
	c.TextC(360, 374, "Your PC will go back to having only its antivirus.", Font{Size: 13.5}, colText)
	w.Button(c, 190, 440, 160, 44, "Keep the cat", true, func() {
		if core.IsInstalled() {
			s.page = "manage"
		} else {
			w.Close()
		}
	})
	w.Button(c, 370, 440, 160, 44, "Uninstall", false, s.uninstall)
}

// ---------------------------------------------------------------- notebook

type notebook struct {
	win    *Win
	alerts []rules.Alert
	open   string
	stamp  string
	copied string // the entry whose text was just copied
}

func when(t time.Time) string {
	now := time.Now()
	switch {
	case t.YearDay() == now.YearDay() && t.Year() == now.Year():
		return "Today " + t.Format("15:04")
	case now.Sub(t) < 6*24*time.Hour:
		return t.Format("Mon 15:04")
	}
	return t.Format("2 Jan 15:04")
}

func (n *notebook) load() {
	all := append(core.ReadAlerts(core.AlertsFile()), core.ReadAlerts(core.UserAlertsFile())...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].Time.After(all[j].Time) })
	if len(all) > 300 {
		all = all[:300]
	}
	n.alerts = all
}

// RunNotebook shows the history of everything the cat noticed.
func RunNotebook() {
	Init()
	n := &notebook{}
	n.load()
	n.win = NewWin(core.CatName+"'s notebook", 760, 640)
	n.win.Draw = n.draw
	n.win.OnClose = Quit
	n.win.OnTimer = func() {
		before := len(n.alerts)
		n.load()
		if len(n.alerts) != before {
			n.win.Invalidate()
		}
	}
	call(pSetTimer, n.win.hwnd, 1, 4000, 0)
	n.win.Show()
	Loop()
}

func (n *notebook) draw(c *Canvas, w *Win) {
	const top, cardW, x = 112.0, 712.0, 24.0
	y := top + 8 - w.Scroll
	fT := Font{Size: 13.5, Bold: true}
	fB := Font{Size: 12.5}
	for i := range n.alerts {
		a := &n.alerts[i]
		lvl := a.Level
		if lvl < 0 || lvl > 4 {
			lvl = 0
		}
		st := levelStyles[lvl]
		open := n.open == a.ID
		h := 62.0
		var explain, advice, saw, also []string
		fM := Font{Size: 10.5, Mono: true}
		fS := Font{Size: 10.5}
		if open { // the full story: nothing is cut short here
			explain = c.Wrap(a.Explain, fB, cardW-44, 40)
			advice = c.Wrap(a.Advice, fB, cardW-44, 30)
			if all := c.Wrap(a.Evidence, fM, cardW-60, 60); len(all) > 1 {
				saw = all // the closed card only shows its first line
			}
			for _, s := range a.Also {
				also = append(also, c.Wrap("+ "+s, fS, cardW-44, 6)...)
			}
			h += float64(len(explain)+len(advice))*17.5 + 44 + 36
			if len(saw) > 0 {
				h += float64(len(saw))*14 + 12 + 8
			}
			if len(also) > 0 {
				h += float64(len(also))*15 + 6
			}
		}
		if y+h > top-20 && y < w.H {
			id := a.ID
			over := w.Hot(c, x, y, cardW, h, func() {
				if n.open == id {
					n.open = ""
				} else {
					n.open = id
				}
			})
			bg := color.Color(colPaper)
			if over {
				bg = colWhite
			}
			c.Fill(RRect(x, y+2, cardW, h, 12), rgba(0x000000, 18))
			c.Fill(RRect(x, y, cardW, h, 12), bg)
			c.Fill(RRect(x+8, y+10, 4, h-20, 2), st.Accent)
			cw := c.TextW(st.Label, Font{Size: 9, Bold: true}) + 14
			c.Fill(RRect(x+22, y+11, cw, 17, 8.5), st.Accent)
			c.Text(x+29, y+13.5, st.Label, Font{Size: 9, Bold: true}, colWhite)
			title := c.Wrap(a.Title, fT, cardW-cw-170, 1)
			if len(title) > 0 {
				c.Text(x+30+cw, y+9.5, title[0], fT, colInk)
			}
			ts := when(a.Time)
			c.Text(x+cardW-14-c.TextW(ts, Font{Size: 10.5}), y+12, ts, Font{Size: 10.5}, colMuted)
			ev := a.Evidence
			if ev == "" {
				ev = a.Source
			}
			if l := c.Wrap(ev, Font{Size: 10.5, Mono: true}, cardW-44, 1); len(l) > 0 {
				c.Text(x+22, y+37, l[0], Font{Size: 10.5, Mono: true}, colText)
			}
			if open {
				yy := y + 62
				for _, l := range explain {
					c.Text(x+22, yy, l, fB, colText)
					yy += 17.5
				}
				yy += 6
				if len(saw) > 0 {
					bh := float64(len(saw))*14 + 12
					c.Fill(RRect(x+22, yy, cardW-44, bh, 7), colCode)
					for i, l := range saw {
						c.Text(x+30, yy+6+float64(i)*14, l, fM, colInk)
					}
					yy += bh + 8
				}
				if len(also) > 0 {
					for _, l := range also {
						c.Text(x+22, yy, l, fS, colMuted)
						yy += 15
					}
					yy += 6
				}
				c.Text(x+22, yy, "What to do", Font{Size: 12.5, Bold: true}, st.Accent)
				meta := a.Source
				if a.Mitre != "" {
					meta += "  -  MITRE ATT&CK " + a.Mitre
				}
				meta += "  -  score " + itoa(a.Score) + "/100"
				c.Text(x+cardW-14-c.TextW(meta, Font{Size: 10}), yy+2, meta, Font{Size: 10}, colMuted)
				yy += 19
				for _, l := range advice {
					c.Text(x+22, yy, l, fB, colText)
					yy += 17.5
				}
				label := "Copy this"
				if n.copied == id {
					label = "Copied"
				}
				al := *a
				w.Button(c, x+cardW-14-120, yy+4, 120, 28, label, false, func() {
					if setClipboardText(w.hwnd, CopyText(&al)) {
						n.copied = id
					}
				})
			}
		}
		y += h + 10
	}
	total := y + w.Scroll - top
	w.MaxScr = 0
	if total > w.H-top {
		w.MaxScr = total - (w.H - top)
	}
	// header (drawn last so the list scrolls underneath)
	c.Rect(0, 0, w.W, top, rgb(0xF6F3EA))
	c.Rect(0, top, w.W, 1, colBorder)
	DrawCat(c, 18, 6, 0.44, 1, 0)
	c.Text(118, 22, core.CatName+"'s notebook", Font{Size: 22, Bold: true}, colInk)
	sub := "Nothing suspicious so far. Good."
	if len(n.alerts) > 0 {
		sub = itoa(len(n.alerts)) + " things noted. Click one to read the full story."
	}
	c.Text(118, 58, sub, Font{Size: 12.5}, colMuted)
	if len(n.alerts) == 0 {
		DrawCat(c, 280, 200, 1, 1, 0)
		c.TextC(380, 450, "All quiet on patrol", Font{Size: 18, Bold: true}, colInk)
	}
}
