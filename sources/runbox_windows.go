//go:build windows

package sources

import (
	"strings"
	"sync"
	"time"

	"pawlice/rules"
)

// What the desktop (Explorer) started in the last minutes, with its command
// line and process number. A command typed in the Run box is started by
// Explorer: this is how an alert on the typed text finds the exact program,
// instead of searching the running programs for a look-alike.

type started struct {
	pid int
	cmd string
	at  time.Time
}

var fromDesktop = struct {
	sync.Mutex
	list []started
}{}

const fromDesktopKeep = 2 * time.Minute

// StartedByDesktop reports whether this record is a program started by Explorer.
func StartedByDesktop(ev *rules.Event) bool {
	return ev.Kind == rules.KindProc && strings.HasSuffix(strings.ToLower(ev.F("parent")), `\explorer.exe`)
}

// NoteStart remembers a program started by Explorer.
func NoteStart(ev *rules.Event) {
	pid := winPid(ev.F("pid"))
	if pid <= 4 || ev.F("cmdline") == "" {
		return
	}
	now := time.Now()
	fromDesktop.Lock()
	defer fromDesktop.Unlock()
	keep := fromDesktop.list[:0]
	for _, s := range fromDesktop.list {
		if now.Sub(s.at) < fromDesktopKeep && s.pid != pid {
			keep = append(keep, s)
		}
	}
	if len(keep) > 200 {
		keep = keep[len(keep)-200:]
	}
	fromDesktop.list = append(keep, started{pid, ev.F("cmdline"), now})
}

// RunBoxStarted returns the process numbers of the programs Explorer started
// lately with the command that was typed in the Run box, newest first.
func RunBoxStarted(typed string) []int {
	now := time.Now()
	fromDesktop.Lock()
	defer fromDesktop.Unlock()
	var out []int
	for i := len(fromDesktop.list) - 1; i >= 0; i-- {
		s := fromDesktop.list[i]
		if now.Sub(s.at) < fromDesktopKeep && rules.RunBoxMatch(typed, s.cmd) {
			out = append(out, s.pid)
		}
	}
	return out
}
