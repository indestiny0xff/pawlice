package rules

import "testing"

func TestOddPlaces(t *testing.T) {
	// the memory check: where a program runs from
	for path, want := range map[string]bool{
		`C:\Users\bob\Downloads\setup.exe`:                                    true,
		`C:\Users\bob\AppData\Local\Temp\a1\x.exe`:                            true,
		`C:\Users\bob\AppData\Roaming\upd\svc.exe`:                            true,
		`C:\Users\Public\run.exe`:                                             true,
		`C:\Users\Public\Libraries\x\run.exe`:                                 true,
		`C:\Users\Default\AppData\x.exe`:                                      true,
		`C:\ProgramData\x.exe`:                                                true,
		`C:\ProgramData\upd\x.exe`:                                            true,
		`C:\Users\bob\Documents\invoice.exe`:                                  true,
		`C:\Users\bob\OneDrive\Pictures\holiday\photo.exe`:                    true,
		`C:\Users\bob\Desktop\tool.exe`:                                       true,
		`C:\Users\bob\Music\a\b\c\player.exe`:                                 true,
		`C:\Users\bob\Videos\clip.exe`:                                        true,
		`C:\Users\bob\Saved Games\x.exe`:                                      true,
		`C:\Users\bob\run.exe`:                                                true, // loose in the profile
		`C:\run.exe`:                                                          true, // loose in the root of the disk
		`D:\autorun.exe`:                                                      true,
		`\\192.168.1.7\share\tool.exe`:                                        true, // straight from another computer
		`\\live.example.com@SSL\DavWWWRoot\x.exe`:                             true,
		`C:\$Recycle.Bin\S-1-5-21-1\$R1.exe`:                                  true,
		`C:\PerfLogs\a.exe`:                                                   true,
		`C:\Windows\Tasks\svc.exe`:                                            true,
		`C:\Windows\Temp\x.exe`:                                               true,
		`C:\Windows\tracing\x.exe`:                                            true,
		`C:\Windows\System32\spool\drivers\color\x.exe`:                       true,
		`C:\Windows\System32\Tasks\x.exe`:                                     true,
		`C:\Windows\debug\WIA\x.exe`:                                          true,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`:               false,
		`C:\Program Files (x86)\Steam\steam.exe`:                              false,
		`C:\Windows\System32\notepad.exe`:                                     false,
		`C:\Windows\explorer.exe`:                                             false,
		`C:\Windows\System32\spool\tools\x.exe`:                               false,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe`: false,
		`D:\Games\Launcher\game.exe`:                                          false,
		`C:\Tools\sub\x.exe`:                                                  false,
	} {
		if got := MemInteresting(path); got != want {
			t.Errorf("MemInteresting(%q) = %v, want %v", path, got, want)
		}
	}

	// the rules that look at who started a program: narrower for personal folders
	odd := re(oddDirWin)
	for chain, want := range map[string]bool{
		`C:\Windows\System32\cmd.exe < C:\Users\bob\Documents\invoice.exe < C:\Windows\explorer.exe`: true,
		`C:\Users\bob\Pictures\holiday\photo.exe`:                                                    true, // one folder down still counts
		`C:\Users\bob\Desktop\tool.exe < C:\Windows\explorer.exe`:                                    true,
		`C:\Users\bob\run.exe`:                                            true,
		`E:\setup.exe < C:\Windows\explorer.exe`:                          true,
		`\\10.0.0.5\c$\x.exe < C:\Windows\System32\services.exe`:          true,
		`C:\Windows\Tasks\svc.exe`:                                        true,
		`C:\PerfLogs\a.exe`:                                               true,
		`C:\Users\bob\Downloads\CodingTest.exe < C:\Windows\explorer.exe`: true,
		// a developer's project tree, deep inside Documents or Desktop: quiet
		`C:\Users\bob\Documents\GitHub\myapp\bin\Debug\myapp.exe < C:\Windows\explorer.exe`: false,
		`C:\Users\bob\Desktop\Code\proj\build\tool.exe`:                                     false,
		`C:\Windows\System32\cmd.exe < C:\Windows\explorer.exe`:                             false,
		`C:\Program Files\nodejs\node.exe < C:\Windows\System32\cmd.exe`:                    false,
		`C:\Tools\sub\x.exe`: false,
	} {
		if got := odd.MatchString(chain); got != want {
			t.Errorf("odd starter in %q = %v, want %v", chain, got, want)
		}
	}

	// end to end: a program in Documents force-closing the browser
	sys := `C:\Windows\System32\`
	al := NewEngineFor("windows").Evaluate(winProc(sys+"taskkill.exe", `taskkill /F /IM chrome.exe`, `C:\Users\bob\Documents\invoice.exe < C:\Windows\explorer.exe`))
	if al == nil || al.RuleID != "LANG-KILL" {
		t.Errorf("program in Documents closing the browser: %+v", al)
	}
	// and from deep inside a project: quiet
	if al := NewEngineFor("windows").Evaluate(winProc(sys+"taskkill.exe", `taskkill /F /IM chrome.exe`, `C:\Users\bob\Documents\GitHub\myapp\bin\Debug\myapp.exe < C:\Windows\explorer.exe`)); al != nil {
		t.Errorf("a developer's own build should stay quiet: %s", al.RuleID)
	}
}

func TestOddPlacesUnix(t *testing.T) {
	run := func(os, image, cmd string) string {
		al := NewEngineFor(os).Evaluate(&Event{Kind: KindProc, Text: cmd, Fields: map[string]string{"cmdline": cmd, "image": image, "pid": "4242"}})
		if al == nil {
			return ""
		}
		return al.RuleID
	}
	for _, c := range []struct{ os, image, want string }{
		{"linux", "/tmp/x/update", "NIX-TMP-EXEC"},
		{"linux", "/dev/mqueue/a", "NIX-TMP-EXEC"},
		{"linux", "/run/shm/a", "NIX-TMP-EXEC"},
		{"linux", "/run/user/1000/a", "NIX-TMP-EXEC"},
		{"linux", "/var/lock/a", "NIX-TMP-EXEC"},
		{"linux", "/var/crash/a", "NIX-TMP-EXEC"},
		{"linux", "/home/bob/.local/share/Trash/files/a", "NIX-TMP-EXEC"},
		{"darwin", "/Users/bob/.Trash/Installer", "NIX-TMP-EXEC"},
		{"darwin", "/Users/Shared/helper", "NIX-TMP-EXEC"},
		{"linux", "/memfd:x", "NIX-MEMFD-EXEC"},
		{"linux", "memfd:payload", "NIX-MEMFD-EXEC"},
		{"linux", "/proc/self/fd/3", "NIX-MEMFD-EXEC"},
		{"linux", "/memfd:runc_cloned:/proc/self/exe", ""}, // container tools do this honestly
		{"linux", "/usr/bin/ls", ""},
		{"linux", "/home/bob/bin/tool", ""},
		{"linux", "/run/systemd/thing", ""},
		{"linux", "/tmp/go-build123/b001/exe/main", ""},
		// a freshly downloaded Mac app is first run from here by the system itself
		{"darwin", "/private/var/folders/ab/cd/T/AppTranslocation/1234/d/Thing.app/Contents/MacOS/Thing", ""},
	} {
		if got := run(c.os, c.image, c.image); got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.os, c.image, got, c.want)
		}
	}
	// a system name in a folder for pictures, on a removable disk, or in the Mac's temporary area
	for _, img := range []string{"/home/bob/Pictures/systemd", "/run/media/bob/USB/sshd", "/Volumes/Photos/launchd", "/private/var/folders/ab/cd/T/cron"} {
		os := "linux"
		if img[1] == 'V' || img[1] == 'p' {
			os = "darwin"
		}
		if got := run(os, img, img); got != "NIX-MASQ" {
			t.Errorf("%s: got %q, want NIX-MASQ", img, got)
		}
	}
}
