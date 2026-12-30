package rules

import (
	"strconv"
	"strings"
)

func pidOK(s string) bool {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return err == nil && n > 4
}

// fixFor decides which one-tap remedy (if any) goes with an alert.
func fixFor(r *Rule, e *Event, level int) *Fix {
	if level < LevelCurious || r.Fix == "none" {
		return nil
	}
	switch e.Kind {
	case KindClipboard:
		return &Fix{Kind: FixClipClear, Question: "Want me to empty your clipboard?"}
	case KindRunMRU:
		return &Fix{Kind: FixKillCmd, Question: "Want me to stop it?", Arg: e.Text}
	case KindDownload:
		if p := e.F("path"); p != "" {
			return &Fix{Kind: FixUserFileOff, Question: "Want me to lock this file away?", Target: p}
		}
		return nil
	}
	pid, image := "", ""
	switch r.Fix {
	case "svc":
		if n := e.F("servicename"); n != "" {
			return &Fix{Kind: FixSvcOff, Question: "Want me to switch it off?", Target: n}
		}
		return nil
	case "user":
		if n := e.F("targetusername"); n != "" {
			return &Fix{Kind: FixUserOff, Question: "Want me to lock this account?", Target: n}
		}
		return nil
	case "kill-source":
		pid, image = e.F("sourceprocessid"), e.F("sourceimage")
	case "kill-proc":
		pid, image = e.F("processid"), e.F("image")
	case "kill-parent": // the program that started this one (what it started goes with it)
		pid, image = e.F("parentpid"), e.F("parent")
	default:
		if e.Kind != KindProc && e.Kind != KindScript {
			return nil
		}
		pid, image = e.F("pid"), e.F("image")
		// A rule about what a script started: the tool has usually finished
		// already, the one to stop is the script behind it.
		if img, p := starterOf(r, e); img != "" && pidOK(p) {
			return &Fix{Kind: FixKill, Question: "Want me to stop " + baseName(img) + "?", Target: strings.TrimSpace(p), Arg: img}
		}
	}
	up, upPid := "", ""
	if r.Fix == "" {
		up, upPid = launcherOf(e)
		// A browser put under remote control: the one to pause and stop is
		// the program that started it that way (the browser it started goes
		// with it), when that program runs from an unusual folder.
		if up == "" && browserDriven[r.ID] {
			up, upPid = browserStarter(e)
		}
	}
	if !pidOK(pid) {
		return nil
	}
	return &Fix{Kind: FixKill, Question: "Want me to stop it?", Target: strings.TrimSpace(pid), Arg: image, Up: upPid, UpArg: up}
}

// fixForChange is the remedy for something a watch found.
func fixForChange(c *Change, level int, unix bool) *Fix {
	if level < LevelCurious {
		return nil
	}
	w := c.Watch
	if unix {
		switch {
		case w.Fix == "none" || c.Deleted:
			return nil
		case w.Fix == "user":
			if n, _, ok := strings.Cut(c.New, ":"); ok && n != "" && n != "root" {
				return &Fix{Kind: FixUserOff, Question: "Want me to lock this account?", Target: n}
			}
			return nil
		case w.Type == WDir:
			return &Fix{Kind: FixQuarantine, Question: "Want me to lock this file away?", Target: c.Scope + "/" + c.Name}
		case w.Type == WFile:
			return &Fix{Kind: FixLineDel, Question: "Want me to remove it?", Target: c.Scope, Arg: c.New}
		}
		return nil
	}
	const undo = "Want me to undo it?"
	switch w.Type {
	case WRegValues, WRegNamed, WRegSubVal:
		key, name := c.Scope, c.Name
		if w.Type == WRegSubVal {
			key, name = c.Scope+`\`+c.Name, w.Names[0]
		}
		if c.Created {
			return &Fix{Kind: FixRegDelete, Question: "Want me to remove it?", Target: key, Arg: name}
		}
		return &Fix{Kind: FixRegSet, Question: undo, Target: key, Arg: name, Old: c.Old}
	case WDir:
		return &Fix{Kind: FixQuarantine, Question: "Want me to lock this file away?", Target: c.Scope + `\` + c.Name}
	case WTasks:
		return &Fix{Kind: FixTaskOff, Question: "Want me to switch it off?", Target: c.Name}
	}
	return nil
}
