package rules

import (
	"strconv"
	"strings"
	"testing"
)

func TestLauncherOf(t *testing.T) {
	const (
		sys   = `C:\Windows\System32\`
		ps    = sys + `WindowsPowerShell\v1.0\powershell.exe`
		cmd   = sys + `cmd.exe`
		expl  = `C:\Windows\explorer.exe`
		bad   = `C:\Users\you\Downloads\invoice.exe`
		py    = `C:\Users\you\AppData\Local\Programs\Python\Python312\python.exe`
		term  = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.0\WindowsTerminal.exe`
		steam = `C:\Program Files (x86)\Steam\steam.exe`
	)
	cases := []struct {
		what      string
		image     string
		ancestors []string
		want      string // "" = nobody; otherwise the launcher's path
	}{
		// Windows
		{"tool run by a program through a shell", sys + "netsh.exe", []string{cmd, bad, expl}, bad},
		{"tool run directly by a program", sys + "wevtutil.exe", []string{bad, expl}, bad},
		{"tool run by a script through two shells", sys + "reg.exe", []string{cmd, ps, py, cmd, term}, py},
		{"a shell one-liner started by a program", ps, []string{bad, expl}, bad},
		{"a batch file double-clicked: the topmost shell", sys + "netsh.exe", []string{cmd, cmd, expl}, cmd},
		{"typed in a terminal: the tab's shell, never the terminal", sys + "netsh.exe", []string{ps, term, expl}, ps},
		{"typed in the Run box: nobody above", sys + "netsh.exe", []string{expl}, ""},
		{"started by a part of Windows: nobody", sys + "netsh.exe", []string{sys + "svchost.exe", sys + "services.exe"}, ""},
		{"an ordinary program is the culprit itself", bad, []string{steam, expl}, ""},
		{"a program in Temp: itself, not what started it", `C:\Users\you\AppData\Local\Temp\a\helper.exe`, []string{steam, expl}, ""},
		{"a script host is the culprit itself", sys + "wscript.exe", []string{bad, expl}, ""},
		{"mshta is the culprit itself", sys + "mshta.exe", []string{cmd, bad}, ""},
		{"no chain known", sys + "netsh.exe", nil, ""},
		// Linux and macOS
		{"unix tool run by a script", "/usr/bin/curl", []string{"/usr/bin/bash", "/usr/bin/python3", "/usr/bin/bash", "/usr/libexec/gnome-terminal-server"}, "/usr/bin/python3"},
		{"unix tool run by a downloaded program", "/usr/bin/shred", []string{"/bin/sh", "/home/you/Downloads/update", "/usr/lib/systemd/systemd"}, "/home/you/Downloads/update"},
		{"unix: typed in a terminal, the shell", "/usr/bin/shred", []string{"/usr/bin/zsh", "/usr/bin/kitty"}, "/usr/bin/zsh"},
		{"unix: an interpreter is the culprit itself", "/usr/bin/python3", []string{"/usr/bin/bash", "/usr/bin/kitty"}, ""},
		{"unix: a program outside the system folders is the culprit", "/home/you/Downloads/update", []string{"/usr/bin/bash"}, ""},
		{"unix: started by the system: nobody", "/usr/bin/shred", []string{"/usr/lib/systemd/systemd"}, ""},
		{"mac: tool run by an app", "/usr/bin/security", []string{"/bin/zsh", "/Applications/Free Player.app/Contents/MacOS/Free Player", "/sbin/launchd"}, "/Applications/Free Player.app/Contents/MacOS/Free Player"},
	}
	for _, c := range cases {
		var pids []string
		for i := range c.ancestors {
			pids = append(pids, strconv.Itoa(1000+i))
		}
		e := &Event{Kind: KindProc, Fields: map[string]string{"image": c.image, "pid": "999",
			"ancestors": JoinAncestors(c.ancestors), "ancestorpids": strings.Join(pids, AncestorSep)}}
		img, pid := launcherOf(e)
		if img != c.want {
			t.Errorf("%s: launcher = %q, want %q", c.what, img, c.want)
			continue
		}
		if img != "" {
			at := -1
			for i, a := range c.ancestors {
				if a == img {
					at = i
				}
			}
			// the topmost of a run of identical shells is the one wanted
			if pid != strconv.Itoa(1000+at) {
				t.Errorf("%s: pid = %s, want %d", c.what, pid, 1000+at)
			}
		}
	}
	// a chain without usable process numbers names nobody
	e := &Event{Kind: KindProc, Fields: map[string]string{"image": sys + "netsh.exe", "ancestors": bad}}
	if img, _ := launcherOf(e); img != "" {
		t.Errorf("no numbers: got %q", img)
	}
}

// The remedy of an alert about a tool carries its launcher; the tool itself
// stays the target until the pause really takes hold of the launcher.
func TestFixCarriesLauncher(t *testing.T) {
	const bad = `C:\Users\you\Downloads\invoice.exe`
	cmdline := "net" + "sh advfirewall set allprofiles state off"
	e := &Event{Kind: KindProc, Text: cmdline, Fields: map[string]string{"cmdline": cmdline, "image": `C:\Windows\System32\netsh.exe`, "pid": "4242",
		"ancestors": JoinAncestors([]string{`C:\Windows\System32\cmd.exe`, bad, `C:\Windows\explorer.exe`}), "ancestorpids": "500 < 600 < 700"}}
	al := NewEngine().Evaluate(e)
	if al == nil || al.Fix == nil || al.RuleID != "FW-OFF" {
		t.Fatalf("want FW-OFF with a remedy, got %+v", al)
	}
	if al.Fix.Target != "4242" || al.Fix.Up != "600" || al.Fix.UpArg != bad {
		t.Errorf("remedy = %+v", al.Fix)
	}
	if !ShouldPause(al) {
		t.Error("FW-OFF should pause")
	}
}
