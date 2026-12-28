package rules

import (
	"testing"
	"time"
)

func TestProcTree(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var tr ProcTree
	tr.Add(100, 4, `C:\Windows\explorer.exe`, "", t0)
	tr.Add(200, 100, `C:\Python312\python.exe`, `C:\Windows\explorer.exe`, t0.Add(time.Second))
	tr.Add(300, 200, `C:\Windows\System32\cmd.exe`, `C:\Python312\python.exe`, t0.Add(2*time.Second))

	// reg.exe started by cmd (300): the chain goes up to explorer
	got := JoinAncestors(tr.Ancestors(300, `C:\Windows\System32\cmd.exe`, t0.Add(3*time.Second), 6))
	want := `C:\Windows\System32\cmd.exe < C:\Python312\python.exe < C:\Windows\explorer.exe`
	if got != want {
		t.Errorf("chain = %q, want %q", got, want)
	}
	// a parent we never saw start: only what the record says
	if got := JoinAncestors(tr.Ancestors(999, `C:\Windows\System32\svchost.exe`, t0, 6)); got != `C:\Windows\System32\svchost.exe` {
		t.Errorf("unknown parent: %q", got)
	}
	// the number 300 now belongs to another program: do not borrow its parents
	if got := JoinAncestors(tr.Ancestors(300, `C:\Windows\System32\notepad.exe`, t0.Add(time.Minute), 6)); got != `C:\Windows\System32\notepad.exe` {
		t.Errorf("reused number: %q", got)
	}
	// a "parent" that started after its child is a reused number too
	tr.Add(200, 100, `C:\Other\late.exe`, "", t0.Add(time.Hour))
	if got := JoinAncestors(tr.Ancestors(300, `C:\Windows\System32\cmd.exe`, t0.Add(2*time.Hour), 6)); got != `C:\Windows\System32\cmd.exe < C:\Python312\python.exe` {
		t.Errorf("parent younger than child: %q", got)
	}
	// the top of the chain started before we were watching: its child's record still names it
	var early ProcTree
	early.Add(200, 100, `C:\Python312\python.exe`, `C:\Windows\explorer.exe`, t0)
	if got := JoinAncestors(early.Ancestors(200, `C:\Python312\python.exe`, t0.Add(time.Second), 6)); got != `C:\Python312\python.exe < C:\Windows\explorer.exe` {
		t.Errorf("parent from before the watch: %q", got)
	}
	// depth limit
	if got := tr.Ancestors(300, `C:\Windows\System32\cmd.exe`, t0.Add(3*time.Second), 1); len(got) != 1 {
		t.Errorf("depth 1 gave %v", got)
	}
}

func winProc(image, cmd, ancestors string) *Event {
	return &Event{Kind: KindProc, Text: cmd, Fields: map[string]string{"cmdline": cmd, "image": image, "ancestors": ancestors, "pid": "4242"}}
}

func nixProc(cmd, ancestors string) *Event {
	return &Event{Kind: KindProc, Text: cmd, Fields: map[string]string{"cmdline": cmd, "image": "/usr/bin/x", "ancestors": ancestors, "pid": "4242"}}
}

func TestScriptLanguages(t *testing.T) {
	const (
		py     = `C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe`
		viaCmd = `C:\Windows\System32\cmd.exe < ` + py + ` < C:\Windows\explorer.exe`
		node   = `C:\Program Files\nodejs\node.exe < C:\Windows\System32\cmd.exe`
		packed = `C:\Users\bob\Downloads\CodingTest.exe < C:\Windows\explorer.exe`
		office = `C:\Windows\System32\cmd.exe < C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`
		sys    = `C:\Windows\System32\`
	)
	one := []struct {
		what, os string
		ev       *Event
		rule     string
	}{
		{"python closes the browser", "windows", winProc(sys+"taskkill.exe", `taskkill /F /IM chrome.exe`, py), "LANG-KILL"},
		{"packed program closes telegram", "windows", winProc(sys+"taskkill.exe", `taskkill /f /im Telegram.exe`, packed), "LANG-KILL"},
		{"you close the browser yourself", "windows", winProc(sys+"taskkill.exe", `taskkill /F /IM chrome.exe`, `C:\Windows\System32\cmd.exe < C:\Windows\explorer.exe`), ""},
		{"python closes its own helper", "windows", winProc(sys+"taskkill.exe", `taskkill /F /PID 5120`, py), ""},

		{"python hides a file, through cmd", "windows", winProc(sys+"attrib.exe", `attrib +h +s C:\Users\bob\AppData\Roaming\upd.exe`, viaCmd), "LANG-TOOLS"},
		{"hiding a file, starter unknown", "windows", winProc(sys+"attrib.exe", `attrib +h C:\Users\bob\notes.txt`, ""), ""},
		{"node build looks for the compiler", "windows", winProc(sys+"reg.exe", `reg query "HKLM\Software\Microsoft\VisualStudio\SxS\VS7" /v 17.0`, node), ""},
		{"word starts a hidden tool", "windows", winProc(sys+"attrib.exe", `attrib +h C:\Users\bob\x.tmp`, office), ""},

		{"python runs a disguised temp file", "windows", winProc(py, `python.exe C:\Users\bob\AppData\Local\Temp\rebase.tmp`, `C:\Windows\explorer.exe`), "LANG-TEMPFILE"},
		{"node runs a disguised temp file", "windows", winProc(`C:\Program Files\nodejs\node.exe`, `"C:\Program Files\nodejs\node.exe" "C:\Users\bob\AppData\Local\Temp\a81\cache.dat"`, ""), "LANG-TEMPFILE"},
		{"python runs a real script from temp", "windows", winProc(py, `python.exe C:\Users\bob\AppData\Local\Temp\pip-build\setup.py install`, ""), ""},
		{"python runs your script", "windows", winProc(py, `python.exe C:\Users\bob\project\main.py --log C:\Users\bob\AppData\Local\Temp\run.log`, ""), ""},

		{"python runs a disguised temp file", "linux", nixProc(`sh -c python3 /tmp/rebase.tmp`, "/usr/bin/python3.11 < /usr/bin/bash"), "NIX-LANG-TEMPFILE"},
		{"python runs a hidden temp file", "darwin", nixProc(`python3 /private/tmp/.update`, ""), "NIX-LANG-TEMPFILE"},
		{"python runs a script from tmp", "linux", nixProc(`python3 /tmp/test_thing.py`, ""), ""},
		{"python takes a picture of the screen", "darwin", nixProc(`screencapture -x /tmp/s.png`, "/usr/bin/python3 < /bin/zsh"), "NIX-LANG-TOOLS"},
		{"python reads the clipboard", "linux", nixProc(`xclip -selection clipboard -o`, "/usr/bin/python3.11 < /usr/bin/bash"), "NIX-LANG-TOOLS"},
		{"node reads saved passwords", "linux", nixProc(`secret-tool search --all service chrome`, "/usr/bin/node < /usr/bin/bash"), "LNX-KEYRING-CMD"}, // an older rule already names this one
		{"you take a screenshot", "linux", nixProc(`gnome-screenshot -f /tmp/s.png`, "/usr/bin/bash < /usr/bin/gnome-terminal-server"), ""},
		{"python runs git", "linux", nixProc(`git status --porcelain`, "/usr/bin/python3.11 < /usr/bin/bash"), ""},
	}
	for _, c := range one {
		e := NewEngineFor(c.os)
		al := e.Evaluate(c.ev)
		got := ""
		if al != nil {
			got = al.RuleID
		}
		if got != c.rule {
			t.Errorf("%s (%s): got %q, want %q", c.what, c.os, got, c.rule)
		}
	}

	// taking stock: several look-around commands in a row from a script
	burst := func(ancestors string, cmds ...string) *Alert {
		e := NewEngineFor("windows")
		var last *Alert
		for _, c := range cmds {
			if al := e.Evaluate(winProc(sys+"cmd.exe", c, ancestors)); al != nil && al.RuleID == "LANG-RECON" {
				last = al
			}
		}
		return last
	}
	if burst(viaCmd, `wmic csproduct get uuid`, `tasklist`, `netsh wlan show profiles`) == nil {
		t.Error("python taking stock of the PC: no LANG-RECON")
	}
	if burst(packed, `wmic path win32_VideoController get name`, `systeminfo`, `whoami`) == nil {
		t.Error("packed program taking stock of the PC: no LANG-RECON")
	}
	if burst(viaCmd, `wmic csproduct get uuid`, `tasklist`) != nil {
		t.Error("two commands only should not be enough")
	}
	if burst(`C:\Windows\System32\cmd.exe < C:\Windows\explorer.exe`, `wmic csproduct get uuid`, `tasklist`, `whoami`, `systeminfo`) != nil {
		t.Error("you typing commands yourself is not a script")
	}
	if burst(node, `reg query "HKLM\Software\Microsoft\VisualStudio\SxS\VS7"`, `where msbuild`, `reg query "HKLM\Software\Microsoft\Windows Kits\Installed Roots"`) != nil {
		t.Error("a build looking for the compiler should stay quiet")
	}
}
