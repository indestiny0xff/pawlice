//go:build windows

package sources

import (
	"fmt"
	"testing"

	"pawlice/rules"
)

// Records in the exact shape Windows writes them: the Security log (4688)
// gives process numbers in hexadecimal, Sysmon (1) in decimal.
func sec4688(newPid, creatorPid int, image, parentImage, cmd string) string {
	return fmt.Sprintf(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4688</EventID></System><EventData>`+
		`<Data Name="NewProcessId">0x%x</Data><Data Name="NewProcessName">%s</Data><Data Name="ProcessId">0x%x</Data>`+
		`<Data Name="CommandLine">%s</Data><Data Name="ParentProcessName">%s</Data></EventData></Event>`,
		newPid, image, creatorPid, cmd, parentImage)
}

func sysmon1(pid, ppid int, image, parentImage, cmd string) string {
	return fmt.Sprintf(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1</EventID></System><EventData>`+
		`<Data Name="ProcessId">%d</Data><Data Name="Image">%s</Data><Data Name="CommandLine">%s</Data>`+
		`<Data Name="ParentProcessId">%d</Data><Data Name="ParentImage">%s</Data></EventData></Event>`,
		pid, image, cmd, ppid, parentImage)
}

func TestWindowsAncestors(t *testing.T) {
	const (
		explorer = `C:\Windows\explorer.exe`
		python   = `C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe`
		cmd      = `C:\Windows\System32\cmd.exe`
		attrib   = `C:\Windows\System32\attrib.exe`
	)
	want := cmd + rules.AncestorSep + python + rules.AncestorSep + explorer

	for _, src := range []struct {
		name string
		ch   Channel
		rec  func(pid, ppid int, image, parent, cmdline string) string
		base int
	}{
		{"Security log", Channel{Short: "security", Label: "Security log"}, sec4688, 41000},
		{"Sysmon", Channel{Short: "sysmon", Label: "Sysmon"}, sysmon1, 52000},
	} {
		procTree = rules.ProcTree{}
		py, sh, tool := src.base+1, src.base+2, src.base+3
		parse(src.ch, src.rec(py, 900, python, explorer, `python.exe test.py`))
		parse(src.ch, src.rec(sh, py, cmd, python, `cmd.exe /c attrib +h +s C:\Users\bob\AppData\Roaming\upd.exe`))
		ev := parse(src.ch, src.rec(tool, sh, attrib, cmd, `attrib +h +s C:\Users\bob\AppData\Roaming\upd.exe`))
		if ev == nil || ev.Kind != rules.KindProc {
			t.Fatalf("%s: the record was not read as a program start: %+v", src.name, ev)
		}
		if got := ev.F("ancestors"); got != want {
			t.Errorf("%s: ancestors = %q\n want %q", src.name, got, want)
		}
		// and the rule that needs the grandparent fires on it
		al := rules.NewEngine().Evaluate(ev)
		if al == nil || al.RuleID != "LANG-TOOLS" {
			t.Errorf("%s: want LANG-TOOLS, got %+v", src.name, al)
		}
	}
}
