package rules

import (
	"regexp"
	"strings"
)

// When an alert is about a small system tool (netsh, wevtutil, reg, a shell
// one-liner), the tool has usually finished before anyone can react. The one
// that matters is the program that launched it: it is still running and about
// to do the next thing. launcherOf finds it in the chain of ancestors.
//
// It climbs only from tools and shells, never from an ordinary program (that
// one is the culprit itself). It goes up through shells, stops at the first
// real program, and never names a terminal, an editor or a part of the
// system: when the chain is only shells up to one of those, the topmost shell
// is the launcher (a batch file, a one-liner, the tab the command was typed in).

var (
	// shells and wrappers a command passes through
	reShellWin = regexp.MustCompile(`(?i)^(cmd|powershell|pwsh|conhost)\.exe$`)
	reShellNix = regexp.MustCompile(`^(sh|bash|dash|zsh|fish|ksh|csh|tcsh|ash|busybox|env|sudo|doas|nohup|timeout|xargs|setsid|nice)$`)
	// Windows tools that live in the system folder
	reSysDirWin = regexp.MustCompile(`(?i)\\windows\\(system32|syswow64|sysnative)\\`)
	reSysDirNix = regexp.MustCompile(`^(/usr)?/s?bin/|^/usr/local/s?bin/|^/opt/homebrew/s?bin/`)
	// programs that run somebody's script or file: they are the culprit
	// themselves, not a tool something else used
	reHostToolWin = regexp.MustCompile(`(?i)^(wscript|cscript|mshta|rundll32|regsvr32|msiexec|dllhost|svchost|installutil|regasm|regsvcs|msbuild)\.exe$`)
	reInterpNix   = regexp.MustCompile(`^(python[0-9.]*|node|nodejs|ruby[0-9.]*|perl[0-9.]*|php[0-9.]*|java|lua[0-9.]*|osascript|deno|bun|tclsh|wish|Rscript|pwsh)$`)
	// where commands are typed, and parts of the system: never the launcher
	reNeverWin = regexp.MustCompile(`(?i)^(explorer|windowsterminal|openconsole|wt|code|code - insiders|cursor|windsurf|devenv|powershell_ise|` +
		`idea64|pycharm64|goland64|rider64|webstorm64|clion64|sublime_text|notepad\+\+|mintty|alacritty|wezterm-gui|conemu64|conemuc64|conemu|cmder|tabby|hyper|` +
		`services|svchost|taskhostw|taskeng|wininit|winlogon|userinit|sihost|runtimebroker|lsass|csrss|smss|system|sshd|wsl|wslhost|wmiprvse|searchhost|startmenuexperiencehost)\.exe$|^system$`)
	reNeverNix = regexp.MustCompile(`^(systemd|init|launchd|login|sshd|cron|crond|atd|dbus-daemon|dbus-broker|gnome-shell|plasmashell|kded[0-9]*|ksmserver|` +
		`gnome-terminal-server|gnome-terminal-|konsole|xterm|kitty|alacritty|foot|tilix|terminator|xfce4-terminal|wezterm-gui|ptyxis|kgx|tmux.*|screen|` +
		`code|cursor|Terminal|iTerm2|Finder|Dock|loginwindow|kernel_task|WindowServer|gdm.*|sddm.*|lightdm.*|Xorg|Xwayland|containerd.*|dockerd|runc)$`)
)

func launcherOf(ev *Event) (image, pid string) {
	if ev == nil {
		return "", ""
	}
	img := strings.TrimSpace(ev.F("image"))
	chainText := ev.F("ancestors")
	if img == "" || chainText == "" {
		return "", ""
	}
	unix := strings.HasPrefix(img, "/")
	shell, sysDir, culprit, never := reShellWin, reSysDirWin, reHostToolWin, reNeverWin
	if unix {
		shell, sysDir, culprit, never = reShellNix, reSysDirNix, reInterpNix, reNeverNix
	}
	base := baseName(img)
	// Only climb from a tool or a shell.
	if culprit.MatchString(base) || (!shell.MatchString(base) && !sysDir.MatchString(img)) {
		return "", ""
	}
	chain := strings.Split(chainText, AncestorSep)
	pids := strings.Split(ev.F("ancestorpids"), AncestorSep)
	for i, a := range chain {
		if i >= 8 {
			break
		}
		a = strings.TrimSpace(a)
		b := baseName(a)
		if a == "" || never.MatchString(b) {
			break
		}
		p := ""
		if i < len(pids) {
			p = strings.TrimSpace(pids[i])
		}
		if !pidOK(p) {
			break
		}
		image, pid = a, p
		if !shell.MatchString(b) {
			break // a real program: that is the launcher
		}
	}
	return image, pid
}
