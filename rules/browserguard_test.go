package rules

import (
	"testing"
	"time"
)

func TestBrowserGuard(t *testing.T) {
	const (
		chrome  = `C:\Program Files\Google\Chrome\Application\chrome.exe`
		edge    = `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
		bad     = `C:\Users\bob\Downloads\setup_x64.exe`
		dbg     = ` --remote-debugging-` + `port=9222`
		tmpCopy = ` --user-data-dir="C:\Users\bob\AppData\Local\Temp\prof_7f3a"`
		realDir = ` --user-data-dir="C:\Users\bob\AppData\Local\Google\Chrome\User Data"`
	)
	proc := func(image, cmd, parent string, extra ...string) *Event {
		f := map[string]string{"image": image, "cmdline": cmd, "parent": parent, "pid": "4242"}
		for i := 0; i+1 < len(extra); i += 2 {
			f[extra[i]] = extra[i+1]
		}
		return &Event{Kind: KindProc, Text: cmd, Fields: f}
	}
	thread := func(src, dst string) *Event {
		return &Event{Kind: KindWinEvent, Channel: "sysmon", ID: 8, Fields: map[string]string{"sourceimage": src, "targetimage": dst, "sourceprocessid": "4242"}}
	}
	cases := []struct {
		what  string
		ev    *Event
		rule  string // "" = no alert about the browser
		min   int
		pause bool
	}{
		// a copy of the profile, driven from outside
		{"copy of the profile, started by a program from Downloads", proc(chrome, `"`+chrome+`"`+dbg+tmpCopy, bad), "BROWSER-COPY", 88, true},
		{"copy of the profile, started from a terminal", proc(chrome, `"`+chrome+`"`+dbg+tmpCopy, `C:\Windows\System32\cmd.exe`), "BROWSER-COPY", 64, false},
		{"the real profile: the ordinary remote-control rule", proc(chrome, `"`+chrome+`"`+dbg+realDir, bad), "BROWSER-DEBUG", 76, true},
		{"a throw-away profile without remote control", proc(chrome, `"`+chrome+`"`+tmpCopy, bad), "", 0, false},
		{"a testing tool's throw-away profile", proc(chrome, `chrome.exe --remote-debugging-`+`port=0 --user-data-dir="C:\Users\bob\AppData\Local\Temp\puppeteer_dev_chrome_profile-a1"`, `C:\Program Files\nodejs\node.exe`), "", 0, false},
		{"an editor's debugging profile", proc(chrome, `chrome.exe --remote-debugging-`+`pipe --user-data-dir="C:\Users\bob\AppData\Roaming\Code\User\workspaceStorage\ab12\ms-vscode.js-debug\.profile"`, `C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe`), "", 0, false},

		// a stranger in the browser's folder
		{"unsigned program in Chrome's folder", proc(`C:\Program Files\Google\Chrome\Application\chrome_helper.exe`, `chrome_helper.exe`, bad, "signed", "no"), "BROWSER-STRANGER", 84, true},
		{"unsigned program in a version folder of Edge", proc(`C:\Program Files (x86)\Microsoft\Edge\Application\159.0.1\upd.exe`, `upd.exe`, bad, "signed", "no"), "BROWSER-STRANGER", 84, true},
		{"unsigned program in a per-user Chrome", proc(`C:\Users\bob\AppData\Local\Google\Chrome\Application\x.exe`, `x.exe`, bad, "signed", "no"), "BROWSER-STRANGER", 84, true},
		{"the browser's own signed helper, whatever its name", proc(`C:\Program Files\Google\Chrome\Application\PlatformExperienceHelper\platform_experience_helper.exe`, `platform_experience_helper.exe`, chrome, "signed", "yes"), "", 0, false},
		{"signature not checked (not told): say nothing", proc(`C:\Program Files\Google\Chrome\Application\new_thing.exe`, `new_thing.exe`, chrome), "", 0, false},
		{"unsigned program somewhere else", proc(`C:\Program Files\SomeApp\app.exe`, `app.exe`, bad, "signed", "no"), "", 0, false},

		// code pushed into the browser
		{"a program from Downloads injects into Chrome", thread(bad, chrome), "SYS-THREAD-BROWSER", 86, true},
		{"a program from Temp injects into Edge", thread(`C:\Users\bob\AppData\Local\Temp\a.exe`, edge), "SYS-THREAD-BROWSER", 86, true},
		{"the browser injects into itself", thread(`C:\Users\bob\AppData\Local\Google\Chrome\Application\chrome.exe`, `C:\Users\bob\AppData\Local\Google\Chrome\Application\chrome.exe`), "", 0, false},
		{"an installed program injects into Chrome", thread(`C:\Program Files\Some AV\shield.exe`, chrome), "", 0, false},
		{"a taken-over Windows program (MSBuild) injects into Chrome", thread(`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe`, chrome), "SYS-THREAD-BROWSER", 86, true},
		{"a taken-over Windows program (grpconv) injects into Edge", thread(`C:\Windows\System32\grpconv.exe`, edge), "SYS-THREAD-BROWSER", 86, true},
		{"a fake chrome.exe in Temp injects into the real one", thread(`C:\Users\bob\AppData\Local\Temp\chrome.exe`, chrome), "SYS-THREAD-BROWSER", 86, true},
		{"Windows' own console host and Chrome", thread(`C:\Windows\System32\csrss.exe`, chrome), "", 0, false},
		{"Windows' crash reporter and Chrome", thread(`C:\Windows\System32\WerFault.exe`, chrome), "", 0, false},
		{"the antivirus and Chrome", thread(`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MsMpEng.exe`, chrome), "", 0, false},

		// a browser started out of sight, without any remote-control switch
		{"hidden browser started by a program from Temp", proc(chrome, `"`+chrome+`" --headless --disable-gpu`, `C:\Users\bob\AppData\Local\Temp\updater.exe`), "BROWSER-GHOST", 80, true},
		{"hidden browser started by a taken-over MSBuild", proc(chrome, `"`+chrome+`" --headless`, `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe`), "BROWSER-GHOST", 80, true},
		{"off-screen browser started by a taken-over grpconv", proc(chrome, `"`+chrome+`" --no-first-run --window-position=-10000,-10000 --window-size=1,1`, `C:\Windows\System32\grpconv.exe`), "BROWSER-GHOST", 80, true},
		{"hidden browser from a terminal", proc(chrome, `"`+chrome+`" --headless --disable-gpu https://example.com`, `C:\Windows\System32\cmd.exe`), "", 0, false},
		{"hidden browser from PowerShell", proc(chrome, `"`+chrome+`" --headless https://example.com`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`), "", 0, false},
		{"hidden browser from a scheduled task", proc(edge, `"`+edge+`" --headless https://example.com`, `C:\Windows\System32\svchost.exe`), "", 0, false},
		{"hidden browser from an installed program", proc(chrome, `"`+chrome+`" --headless https://example.com`, `C:\Program Files\SomeApp\app.exe`), "", 0, false},
		{"page printed to PDF by a program from Temp", proc(chrome, `"`+chrome+`" --headless --print-to-pdf=C:\Users\bob\a.pdf https://example.com`, `C:\Users\bob\AppData\Local\Temp\report.exe`), "", 0, false},
		{"the browser's own hidden helper", proc(edge, `"`+edge+`" --headless --type=utility`, edge), "", 0, false},
		{"ordinary browser start by a program from Temp", proc(chrome, `"`+chrome+`" https://example.com`, `C:\Users\bob\AppData\Local\Temp\setup.exe`), "", 0, false},

		{"injection into something that is not a browser: the general rule", thread(bad, `C:\Windows\System32\notepad.exe`), "SYS-THREAD", 72, false},
	}
	for _, c := range cases {
		al := NewEngine().Evaluate(c.ev)
		got := ""
		if al != nil {
			got = al.RuleID
		}
		if c.rule == "" {
			if browserDriven[got] || got == "BROWSER-STRANGER" || got == "SYS-THREAD-BROWSER" || got == "SYS-THREAD" {
				t.Errorf("%s: FALSE POSITIVE %s (score %d)", c.what, got, al.Score)
			}
			continue
		}
		if got != c.rule {
			t.Errorf("%s: got %q, want %s", c.what, got, c.rule)
			continue
		}
		if al.Score < c.min {
			t.Errorf("%s: score %d, want at least %d", c.what, al.Score, c.min)
		}
		if ShouldPause(al) != c.pause {
			t.Errorf("%s: pause = %v, want %v (score %d, remedy %+v)", c.what, ShouldPause(al), c.pause, al.Score, al.Fix)
		}
	}
}

// Force-closing the browser and then starting it under remote control is one
// move: the second step is scored as very serious.
func TestBrowserKillThenDrive(t *testing.T) {
	const chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	now := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	drive := func() *Event {
		cmd := `"` + chrome + `" --remote-debugging-` + `port=9222`
		return &Event{Kind: KindProc, Text: cmd, Fields: map[string]string{"image": chrome, "cmdline": cmd, "parent": `C:\Windows\System32\cmd.exe`, "pid": "4242"}}
	}
	kill := &Event{Kind: KindProc, Text: `taskkill /F /IM chrome.exe`, Fields: map[string]string{"image": `C:\Windows\System32\taskkill.exe`, "cmdline": `taskkill /F /IM chrome.exe`, "pid": "77"}}

	// alone: the ordinary, milder alert
	e := NewEngine()
	e.Now = func() time.Time { return now }
	if al := e.Evaluate(drive()); al == nil || al.RuleID != "BROWSER-DEBUG" || al.Score >= 70 || ShouldPause(al) {
		t.Fatalf("alone: %+v", al)
	}

	// right after a force-close: very serious, and paused
	e = NewEngine()
	e.Now = func() time.Time { return now }
	e.Evaluate(kill)
	now = now.Add(20 * time.Second)
	al := e.Evaluate(drive())
	if al == nil || al.RuleID != "BROWSER-DEBUG" || al.Score < 92 || !ShouldPause(al) {
		t.Fatalf("after a force-close: %+v", al)
	}
	if len(al.Also) == 0 || al.Also[0] != "A command had just force-closed your browser" {
		t.Errorf("the alert should say why: %v", al.Also)
	}

	// long after: back to the ordinary alert
	e = NewEngine()
	e.Now = func() time.Time { return now }
	e.Evaluate(kill)
	now = now.Add(10 * time.Minute)
	if al := e.Evaluate(drive()); al == nil || al.Score >= 70 {
		t.Fatalf("ten minutes later: %+v", al)
	}

	// closing another program does not count
	e = NewEngine()
	e.Now = func() time.Time { return now }
	e.Evaluate(&Event{Kind: KindProc, Text: `taskkill /F /IM notepad.exe`, Fields: map[string]string{"pid": "78"}})
	if al := e.Evaluate(drive()); al == nil || al.Score >= 70 {
		t.Fatalf("after closing notepad: %+v", al)
	}
}

func TestBrowserFromOddStarter(t *testing.T) {
	const chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	for _, c := range []struct {
		image, parent string
		want          bool
	}{
		{chrome, `C:\Users\bob\Downloads\setup.exe`, true},
		{chrome, `C:\Users\bob\AppData\Local\Temp\a\b.exe`, true},
		{chrome, `C:\Windows\explorer.exe`, false},
		{chrome, chrome, false},
		{`C:\Users\bob\AppData\Local\Google\Chrome\Application\chrome.exe`, `C:\Users\bob\AppData\Local\Google\Chrome\Application\chrome.exe`, false},
		{chrome, "", false},
		{chrome, `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe`, true},
		{chrome, `C:\Windows\System32\cmd.exe`, false},
		{chrome, `C:\Windows\System32\svchost.exe`, false},
		{chrome, `C:\Program Files\SomeApp\app.exe`, false},
		{`C:\Windows\System32\notepad.exe`, `C:\Users\bob\Downloads\setup.exe`, false},
	} {
		if got := BrowserFromOddStarter(c.image, c.parent); got != c.want {
			t.Errorf("BrowserFromOddStarter(%q, %q) = %v, want %v", c.image, c.parent, got, c.want)
		}
	}
}

// A browser driven by a program from an unusual folder: that program is the
// one to pause and stop, not just the browser.
func TestBrowserStarterIsPaused(t *testing.T) {
	const (
		chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
		bad    = `C:\Users\bob\Downloads\setup_x64.exe`
	)
	cmd := `"` + chrome + `" --headless --remote-debugging-` + `port=9222`
	ev := func(parent string) *Event {
		return &Event{Kind: KindProc, Text: cmd, Fields: map[string]string{"image": chrome, "cmdline": cmd, "parent": parent, "pid": "4242",
			"ancestors": JoinAncestors([]string{parent, `C:\Windows\explorer.exe`}), "ancestorpids": "600 < 700"}}
	}
	al := NewEngine().Evaluate(ev(bad))
	if al == nil || al.Fix == nil || al.Fix.Up != "600" || al.Fix.UpArg != bad || al.Fix.Target != "4242" {
		t.Fatalf("the starter should be carried as the one to pause: %+v", al)
	}
	if !ShouldPause(al) {
		t.Error("it should pause")
	}
	// started from a terminal or the desktop: only the browser
	for _, p := range []string{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `C:\Windows\explorer.exe`, chrome} {
		if al := NewEngine().Evaluate(ev(p)); al == nil || al.Fix == nil || al.Fix.Up != "" {
			t.Errorf("started by %s: nobody above should be paused: %+v", p, al)
		}
	}
}
